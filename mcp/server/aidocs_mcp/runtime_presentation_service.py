from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from .config_schema import SETTINGS_CATALOG, available_config_edit_modes


def _fold_section_errors(
    state: dict[str, object], errors: dict[str, str]
) -> dict[str, object]:
    """Argus B2: a contained section failure is DEGRADED, named, never green.
    Pure: always rebuilt from the same base, so folding twice is harmless."""
    if not errors:
        return state
    out = dict(state)
    prior = str(out.get("reason") or "") if out.get("degraded") else ""
    note = "dashboard sections unavailable: " + ", ".join(sorted(errors))
    out["degraded"] = True
    out["reason"] = (f"{prior}; {note}" if prior else note)[:400]
    out.setdefault("degraded_at", "")
    out.setdefault("last_failure_event_id", "")
    out["section_errors"] = dict(errors)
    return out


def _annotate_display_class(rows: list[dict[str, object]]) -> None:
    """Stamp each event row with ``display_class`` (blocked / failed /
    strike / quiet / normal) from the ONE rule in execution_event_retention,
    so the dashboard never keeps its own block/failure name list."""
    from .execution_event_retention import display_class

    for row in rows:
        if isinstance(row, dict):
            row["display_class"] = display_class(
                str(row.get("event_kind") or ""), str(row.get("status") or "")
            )


def _minimal_degraded_snapshot(
    *,
    session_id: str | None,
    live_only: bool,
    ledger_alarm: dict[str, object] | None,
    error: BaseException,
) -> dict[str, object]:
    """Argus B2 floor: the snapshot could not be built at all. Return the
    smallest snapshot the dashboard can render -- empty sections, gate health
    UNKNOWN, and a degraded_state that carries the strike-ledger alarm read
    before any database access."""
    from .strike_ledger_alarm import merge_alarm

    detail = f"{type(error).__name__}: {error}"[:300]
    state = merge_alarm(
        {
            "degraded": True,
            "reason": f"dashboard snapshot unavailable: {detail}"[:200],
            "degraded_at": "",
            "last_failure_event_id": "",
        },
        ledger_alarm,
    )
    out: dict[str, object] = {
        "snapshot_error": detail,
        "selected_session_id": session_id,
        "selection_reason": "snapshot_unavailable",
        "connected_agents": [],
        "plans": [],
        "degraded_state": state,
        "gate_health": {
            "status": "unknown",
            "reason": "dashboard snapshot unavailable",
            "probes": {},
        },
        "freezes": [],
        "execution": {
            "summary": {},
            "recent": [],
            "recent_signal": [],
            "recent_limit": 0,
            "recent_partial": True,
        },
        "token_usage": {},
    }
    if live_only:
        out["live_only"] = True
        return out
    out.update(
        {
            "project": None,
            "managed_mode": {},
            "sessions": [],
            "selected_session": None,
            "config": {
                "project_config_path": "",
                "session_config_path": "",
                "effective": None,
                "entries": [],
                "bash_policy": {},
                "rbac": {},
                "judge_overrides": {},
                "available_edit_modes": [],
            },
            "sticky_grants": {},
            "partial": {"snapshot_unavailable": True},
        }
    )
    return out


class RuntimePresentationService:
    def __init__(self, runtime: Any) -> None:
        self.runtime = runtime

    def dashboard_rbac(
        self,
        project_root: Path,
    ) -> dict[str, object]:
        """RBAC snapshot for the dashboard's Roles & Users page.

        Phase 5d (2026-05-02). Read-only view of identity_users +
        rbac_roles + rbac_permissions + pending escalations. Each
        section is a flat list optimized for table rendering.
        Mutations (create_user / approve_escalation / etc.) go
        through the existing MCP rbac_* tools — not exposed on the
        dashboard's first cut to keep the trust surface tight.
        """
        from .escalation_store import EscalationStore
        from .identity_store import IdentityStore
        from .rbac_store import RBACStore

        identity = IdentityStore()
        rbac = RBACStore()
        escalations = EscalationStore()

        # Users — identity_users rows.
        users_payload: list[dict[str, object]] = []
        try:
            for u in identity.list_users(project_root):
                # Resolve roles per user.

                users_payload.append(
                    {
                        "user_id": u.user_id,
                        "email": u.email,
                        "role": u.role,
                        "created_at": u.created_at,
                        "disabled": bool(u.disabled),
                    },
                )
        except Exception:
            pass

        # Roles — rbac_roles rows. PERF (2026-05-26): permission counts come
        # from ONE bulk GROUP BY query instead of N per-role round-trips that
        # opened a fresh sqlite connection each. Identical column data, no
        # truth change (still the same rbac_role_permissions rows).
        permission_counts: dict[str, int] = {}
        try:
            permission_counts = rbac.role_permission_counts(project_root)
        except Exception:
            permission_counts = {}
        roles_payload: list[dict[str, object]] = []
        try:
            for r in rbac.list_roles(project_root):
                permission_count = int(permission_counts.get(r.role_id, 0))
                roles_payload.append(
                    {
                        "role_id": r.role_id,
                        "name": r.name,
                        "description": r.description,
                        "is_system": bool(r.is_system),
                        "rank": r.rank,
                        "inherits_from_role_key": r.inherits_from_role_key,
                        "permission_count": permission_count,
                    },
                )
        except Exception:
            pass

        # Permissions — rbac_permissions rows (the catalog).
        perms_payload: list[dict[str, object]] = []
        try:
            for p in rbac.list_permissions(project_root):
                perms_payload.append(
                    {
                        "name": p.name,
                        "description": getattr(p, "description", "") or "",
                    },
                )
        except Exception:
            pass

        # Pending escalations — admins triage these.
        pending_payload: list[dict[str, object]] = []
        try:
            for req in escalations.list_pending(project_root) or []:
                pending_payload.append(
                    {
                        "request_id": req.request_id,
                        "requester_label": req.requester_label,
                        "requester_user_id": req.requester_user_id,
                        "session_id": req.session_id,
                        "task_id": req.task_id,
                        "gate_permission": req.gate_permission,
                        "gate_phrase": req.gate_phrase,
                        "sticky": bool(req.sticky),
                        "created_at": req.created_at,
                        "expires_at": req.expires_at,
                    },
                )
        except Exception:
            pass

        return {
            "users": users_payload,
            "roles": roles_payload,
            "permissions": perms_payload,
            "pending_escalations": pending_payload,
            "summary": {
                "user_count": len(users_payload),
                "active_user_count": sum(1 for u in users_payload if not u["disabled"]),
                "role_count": len(roles_payload),
                "permission_count": len(perms_payload),
                "pending_escalation_count": len(pending_payload),
            },
        }

    def dashboard_sticky_grants(
        self,
        project_root: Path,
        session_id: str | None,
    ) -> dict[str, object]:
        """Active sticky user-intent grants for the selected session
        (backlog #21 — always-visible sticky-perms indicator).

        Display surface: NEVER epoch-filtered (audit/display sees every
        non-revoked grant; only enforcement filters by epoch). Empty
        grants list when no session is selected.
        """
        grants: list[dict[str, object]] = []
        if session_id:
            try:
                from .sticky_grants_store import StickyGrantsStore

                for g in StickyGrantsStore().active_grants_for_session(
                    project_root,
                    session_id,
                ):
                    grants.append(
                        {
                            "grant_id": g.grant_id,
                            "tier": g.tier,
                            "tool": g.tool,
                            "subcommand": g.subcommand,
                            "phrase": g.phrase,
                            "registered_at": g.registered_at,
                            "registered_by": g.registered_by_user_id,
                            "judge_verdict": g.judge_verdict,
                            "confirmation_answer": g.confirmation_answer,
                        },
                    )
            except Exception:
                grants = []
        return {
            "session_id": session_id,
            "grants": grants,
            "count": len(grants),
        }

    def dashboard_judge_overrides(
        self,
        project_root: Path,
        session_id: str | None,
    ) -> dict[str, object]:
        """Judge-rule registry + family-split override state (backlog
        #19 data contract, #22 class-grouped editor surface).

        Each rule row carries its family (bash/git/file_write/network/
        dangerous/credential/general), its verdict class (A credential /
        B sensitive-read / C destructive via judge_taxonomy.classify),
        the locked flag, and whether the current config suppresses it.
        """
        try:
            from .heuristic_judge import JUDGE_FAMILIES, list_judge_rules
            from .judge_overrides import (
                flatten_judge_overrides,
                get_judge_overrides,
            )

            rules = list_judge_rules(project_root)
            overrides = get_judge_overrides(project_root, session_id=session_id)
            suppressed = flatten_judge_overrides(overrides, project_root)
            try:
                from .judge_taxonomy import classify
            except Exception:
                def classify(_rule_id: str) -> str:  # type: ignore[misc]
                    return ""

            rule_rows: list[dict[str, object]] = []
            for rule in rules:
                rule_id = str(rule["rule_id"])
                rule_rows.append(
                    {
                        **rule,
                        "verdict_class": classify(rule_id),
                        "overridden": rule_id in suppressed,
                    },
                )
            return {
                "rules": rule_rows,
                "overrides": overrides,
                "families": list(JUDGE_FAMILIES),
            }
        except Exception:
            return {"rules": [], "overrides": {}, "families": []}

    def dashboard_bash_policy(
        self,
        project_root: Path,
        session_id: str | None,
    ) -> dict[str, object]:
        """Resolve the full bash policy as a per-command tristate grid.

        Phase 5c (2026-05-02). For the dashboard's 3-state allow/deny/
        bubble UI. Returns:

            {
              "commands": {
                "<cmd>": {
                  "factory": "allow" | "deny" | "bubble",
                  "global": "allow" | "deny" | "bubble",
                  "project": "allow" | "deny" | "bubble",
                  "session": "allow" | "deny" | "bubble",
                  "effective": "allow" | "deny" | "bubble",
                  "patterns": ["pattern1", ...],  # effective patterns
                },
                ...
              },
              "default": "allow" | "block",
              "layers": ["factory", "global", "project", "session"],
            }

        Bubble = layer doesn't have an explicit allow/deny entry for
        this command; resolution falls through to lower layers.
        """
        from .config import _DEFAULT_CONFIG, _get_dotted
        from .config_resolver import (
            LAYER_FACTORY,
            LAYER_GLOBAL,
            LAYER_PROJECT,
            LAYER_SESSION,
            LayeredConfigResolver,
        )

        # Universe of commands: union across factory + every layer's
        # explicit allow/deny rows.
        commands: set[str] = set()
        factory_allow = _get_dotted(_DEFAULT_CONFIG, "bash.allow") or {}
        factory_deny = _get_dotted(_DEFAULT_CONFIG, "bash.deny") or {}
        if isinstance(factory_allow, dict):
            commands.update(factory_allow.keys())
        if isinstance(factory_deny, dict):
            commands.update(factory_deny.keys())

        resolver = LayeredConfigResolver()
        layers = (LAYER_FACTORY, LAYER_GLOBAL, LAYER_PROJECT, LAYER_SESSION)

        # Resolve full bash tree to discover any operator-added cmds.
        full = resolver.resolve("bash", project_root, session_id=session_id)
        resolved_value = full.value if isinstance(full.value, dict) else {}
        for k, v in (resolved_value.get("allow") or {}).items():
            commands.add(k)
        for k, v in (resolved_value.get("deny") or {}).items():
            commands.add(k)

        def _cmd_state(layer_value: Any, cmd: str) -> tuple[str, list[str] | None]:
            """Resolve allow/deny/bubble for one command at one layer.

            Per Empire: deny overpowers allow within a layer.
            """
            if not isinstance(layer_value, dict):
                return "bubble", None
            allow = layer_value.get("allow") or {}
            deny = layer_value.get("deny") or {}
            if cmd in deny:
                return "deny", deny.get(cmd)
            if cmd in allow:
                return "allow", allow.get(cmd)
            return "bubble", None

        # For each layer, resolve its own contribution by querying
        # JUST that layer (not the cascade).
        per_layer_values: dict[str, dict[str, Any]] = {}
        # Factory layer.
        per_layer_values[LAYER_FACTORY] = _get_dotted(_DEFAULT_CONFIG, "bash") or {}
        # DB layers — read only that layer's contribution.
        from .config_store import _global_db_path, _project_db_path

        for layer, (db, scope_filter, scope_key) in (
            (LAYER_GLOBAL, (_global_db_path(project_root), "global", "")),
            (LAYER_PROJECT, (_project_db_path(project_root), "project", "")),
            (LAYER_SESSION, (_project_db_path(project_root), "session", session_id or "")),
        ):
            if layer == LAYER_SESSION and not session_id:
                per_layer_values[layer] = {}
                continue
            try:
                layer_value, _, _ = resolver._db_layer(
                    db,
                    "bash",
                    layer,
                    scope_filter=scope_filter,
                    scope_key=scope_key,
                )
                per_layer_values[layer] = layer_value if isinstance(layer_value, dict) else {}
            except Exception:
                per_layer_values[layer] = {}

        out_commands: dict[str, object] = {}
        for cmd in sorted(commands):
            entry: dict[str, object] = {}
            effective_state = "bubble"
            effective_patterns: list[str] | None = None
            for layer in layers:
                state, patterns = _cmd_state(per_layer_values[layer], cmd)
                entry[layer] = state
                # Effective = highest-priority layer with explicit
                # allow/deny. Within layer, deny already won via
                # _cmd_state's order.
                if state != "bubble":
                    effective_state = state
                    effective_patterns = patterns
            entry["effective"] = effective_state
            entry["patterns"] = effective_patterns
            out_commands[cmd] = entry

        # Default policy (the floor when no command matches).
        default_value = resolved_value.get("default") if isinstance(resolved_value, dict) else None
        return {
            "commands": out_commands,
            "default": default_value or "block",
            "layers": list(layers),
        }

    def dashboard_config_entries(
        self,
        project_root: Path,
        session_id: str | None,
    ) -> list[dict[str, object]]:
        """Enriched catalog entries for the dashboard.

        Phase 5 (2026-05-02): each entry now carries dashboard_only,
        is_t0 (the catalog FIELD — #749), effective_layer (which scope
        contributed the resolved value), and origin (per-leaf
        provenance).

        Phase 5b polish (2026-05-03): batch sqlite I/O. Prior version
        called resolver.get_layer_value() once per (setting x scope)
        AND layered.resolve() once per setting - that was 7-8 sqlite
        queries x ~100 catalog entries = 700+ queries per refresh,
        the dominant cost in the 6-10s dashboard refresh. Now we
        pre-fetch each scope full settings dict in 3 SELECTs
        (global/project/session) and resolve from in-memory dicts.
        Sub-key merge for namespace roots (only "bash" today) still
        delegates to layered.resolve since that requires LIKE-prefix
        SQL the batch primitive does not cover.
        """
        from .config_resolver import (
            LAYER_FACTORY,
            LAYER_GLOBAL,
            LAYER_PROJECT,
            LAYER_SESSION,
            LayeredConfigResolver,
        )
        from .config_store import ConfigStore

        entries: list[dict[str, object]] = []
        layered = LayeredConfigResolver()
        store = ConfigStore()
        # Batch pre-fetch: one SELECT per scope, dict lookup thereafter.
        try:
            global_values = store.get_all(project_root, scope="global", scope_key="")
        except Exception:
            global_values = {}
        try:
            project_values = store.get_all(project_root, scope="project", scope_key="")
        except Exception:
            project_values = {}
        session_values: dict[str, object] = {}
        if session_id:
            try:
                session_values = store.get_all(
                    project_root,
                    scope="session",
                    scope_key=session_id,
                )
            except Exception:
                session_values = {}
        scope_dicts = {
            "global": global_values,
            "project": project_values,
            "session": session_values,
        }
        # dev_mode only makes sense for the AIDOCS source project itself
        is_aidocs_source = (
            (project_root / "mcp" / "server" / "aidocs_mcp").is_dir() if project_root else False
        )
        for setting_path, metadata in sorted(SETTINGS_CATALOG.items()):
            if setting_path.startswith("dev.") and not is_aidocs_source:
                continue
            section, _, key = setting_path.rpartition(".")
            # scope_values: O(1) dict lookup per scope (was 1 sqlite per).
            scope_values: dict[str, object] = {}
            for scope in metadata["allowed_scopes"]:
                if scope == "factory":
                    scope_values[scope] = metadata["default"]
                else:
                    scope_values[scope] = scope_dicts.get(scope, {}).get(setting_path)
            # Effective value: leaf-fast-path vs namespace-root fallback.
            # If any scope has a sub-key under setting_path, the entry is
            # a namespace root and needs the resolver-LIKE merge. Else
            # walk the cascade in pure Python.
            prefix = setting_path + "."
            has_descendants = any(
                any(k.startswith(prefix) for k in d) for d in scope_dicts.values()
            )
            resolved_value = None
            origin: dict[str, str] = {}
            effective_layer: str | None = None
            if has_descendants:
                # Namespace root with sub-key contributions - slow path.
                try:
                    resolved = layered.resolve(
                        setting_path,
                        project_root,
                        session_id=session_id,
                    )
                    resolved_value = resolved.value
                    origin = resolved.origin
                except Exception:
                    pass
                for cand in (LAYER_SESSION, LAYER_PROJECT, LAYER_GLOBAL, LAYER_FACTORY):
                    if cand in origin.values():
                        effective_layer = cand
                        break
            else:
                # Leaf setting - fast path. Walk session -> project ->
                # global -> factory; first non-None wins.
                for layer_name, lookup in (
                    (LAYER_SESSION, session_values),
                    (LAYER_PROJECT, project_values),
                    (LAYER_GLOBAL, global_values),
                ):
                    if setting_path in lookup:
                        resolved_value = lookup[setting_path]
                        origin = {setting_path: layer_name}
                        effective_layer = layer_name
                        break
                if resolved_value is None:
                    factory = metadata["default"]
                    if factory is not None:
                        resolved_value = factory
                        origin = {setting_path: LAYER_FACTORY}
                        effective_layer = LAYER_FACTORY
            description = metadata["description"]
            entries.append(
                {
                    "path": setting_path,
                    "section": section,
                    "key": key,
                    "type": metadata["type"],
                    "description": description,
                    "default": metadata["default"],
                    "allowed_values": metadata["allowed_values"],
                    # Editor hints (typed settings editor): JSON / number
                    # format of a string setting, integer bounds.
                    "value_format": metadata["value_format"],
                    "minimum": metadata["minimum"],
                    "maximum": metadata["maximum"],
                    "value_descriptions": metadata["value_descriptions"],
                    "allowed_scopes": metadata["allowed_scopes"],
                    "agent_editable_scopes": metadata["agent_editable_scopes"],
                    "security_sensitive": metadata["security_sensitive"],
                    "dashboard_only": metadata.get("dashboard_only", False),
                    "requires_restart": metadata["requires_restart"],
                    # THE TIER IS A FIELD, NOT A SUBSTRING (#749).
                    # This read used to be `"[T0" in description`, which made
                    # the dashboard's guardrail badge depend on a bracket
                    # surviving inside an English sentence — so rewriting a
                    # description for readability could silently un-flag a
                    # protected setting, with every test still green.
                    #
                    # The first cut kept `"[T0" in description` as the .get()
                    # fallback "for entries built before the field existed".
                    # There are none — is_t0 is a required key of
                    # SettingMetadata and _setting() always emits it — so the
                    # fallback was unreachable in fact and load-bearing in
                    # appearance: it left a live prose dependency sitting in
                    # the security read path for the next reader to trust.
                    # Removed 2026-08-27. The description is now prose, and
                    # only prose.
                    "is_t0": bool(metadata["is_t0"]),
                    # editable=True when the dashboard CAN write this
                    # setting. Agent-editable scopes are one path;
                    # dashboard_only is the other (the dashboard is the
                    # authorized writer of last resort, e.g. dev.kill_
                    # switch). Without this OR the Empire couldn't flip
                    # kill_switch off after enabling it as a deadlock-
                    # recovery measure (2026-05-03 fix).
                    "editable": (
                        "project" in metadata["agent_editable_scopes"]
                        or metadata.get("dashboard_only", False)
                    ),
                    "current_value": (
                        resolved_value if resolved_value is not None else metadata["default"]
                    ),
                    "scope_values": scope_values,
                    "effective_layer": effective_layer,
                    "origin": origin,
                },
            )
        return entries

    def dashboard_token_usage(
        self,
        execution_summary: dict[str, object],
        recent_execution: list[dict[str, object]],
        session_breakdown: list[dict[str, object]] | None = None,
    ) -> dict[str, object]:
        capability_counts: dict[str, int] = {}
        action_counts = {
            str(key): int(value)
            for key, value in (execution_summary.get("by_action_kind") or {}).items()
            if value is not None
        }
        tool_counts = {
            str(key): int(value)
            for key, value in (execution_summary.get("by_tool_name") or {}).items()
            if value is not None
        }
        for event in recent_execution:
            capability_name = str(event.get("capability_name") or "unknown")
            capability_counts[capability_name] = capability_counts.get(capability_name, 0) + 1
        top_capabilities = [
            {"label": label, "count": count}
            for label, count in sorted(
                capability_counts.items(),
                key=lambda item: (-item[1], item[0]),
            )[:8]
        ]
        top_actions = [
            {"label": label, "count": count}
            for label, count in sorted(
                action_counts.items(),
                key=lambda item: (-item[1], item[0]),
            )[:8]
        ]
        # Enrich action data with token estimates when available
        tokens_by_action = execution_summary.get("tokens_by_action_kind") or {}
        if tokens_by_action:
            for item in top_actions:
                ak_tokens = tokens_by_action.get(item["label"], {})
                item["tokens"] = ak_tokens.get("tokens_in", 0) + ak_tokens.get("tokens_out", 0)
        # Tool name breakdown — enrich with token data
        tokens_by_tool = execution_summary.get("tokens_by_tool_name") or {}
        tool_breakdown = []
        for label, count in sorted(tool_counts.items(), key=lambda item: (-item[1], item[0]))[:12]:
            tool_tok = tokens_by_tool.get(label, {})
            tokens = tool_tok.get("tokens_in", 0) + tool_tok.get("tokens_out", 0)
            tool_breakdown.append({"label": label, "count": count, "tokens": tokens})
        # Intent-category aggregation (search/read/edit/prompt)
        _TOOL_CATEGORIES: dict[str, str] = {
            "ai_find": "search",
            "ai_search": "search",
            "ai_text_search": "search",
            "ai_investigate": "search",
            "ai_trace": "search",
            "ai_bundle": "search",
            # ai_slop is the READ-ONLY scanner (post-split; ai_deslop_apply is
            # the mutating tool) → search category. Previously duplicated as
            # "edit" too, and the last-wins dict literal silently mis-categorized
            # its tokens as edit.
            "ai_schema": "search",
            "ai_slop": "search",
            "ai_get_lines": "read",
            "ai_get_symbol_snippet": "read",
            "ai_get_symbol_info": "read",
            "ai_get_dependencies": "read",
            "ai_get_modules": "read",
            "ai_get_module_files": "read",
            "ai_edit_lines": "edit",
            "ai_batch_edit": "edit",
            "ai_replace": "edit",
            "ai_str_replace": "edit",
            "ai_insert_lines": "edit",
            "ai_create_file": "edit",
        }
        # Aggregate tokens by intent category
        tokens_by_tool = execution_summary.get("tokens_by_tool_name") or {}
        category_tokens: dict[str, int] = {}
        category_calls: dict[str, int] = {}
        for tool_name, count in tool_counts.items():
            cat = _TOOL_CATEGORIES.get(tool_name, "other")
            category_calls[cat] = category_calls.get(cat, 0) + count
            tool_tok = tokens_by_tool.get(tool_name, {})
            category_tokens[cat] = (
                category_tokens.get(cat, 0)
                + tool_tok.get("tokens_in", 0)
                + tool_tok.get("tokens_out", 0)
            )
        intent_breakdown = [
            {"label": label, "count": category_calls.get(label, 0), "tokens": tokens}
            for label, tokens in sorted(
                category_tokens.items(),
                key=lambda item: (-item[1], item[0]),
            )
            if tokens > 0 or category_calls.get(label, 0) > 0
        ]
        token_estimates = execution_summary.get("token_estimates") or {}
        tokens_in = int(token_estimates.get("tokens_in", 0))
        tokens_out = int(token_estimates.get("tokens_out", 0))
        # TOKEN-TRUTH (2026-05-26): surface the bounded/exact scope from
        # query_execution_summary so the dashboard renders the breakdown
        # accurately. The aggregate "tokens_in / tokens_out" is either
        # session-exact (when a session is selected) or a recent-window
        # view across all sessions; the session_breakdown is always the
        # recent-window project-wide view. The "reason" string discloses
        # the recent-window cap when one is in effect so users never
        # mistake a bounded count for an all-time total.
        token_estimates_scope = str(
            execution_summary.get("token_estimates_scope") or "session_exact",
        )
        session_breakdown_scope = str(
            execution_summary.get("session_breakdown_scope") or "all_sessions_recent",
        )
        breakdown_event_limit = execution_summary.get("breakdown_event_limit")
        _bounded_suffix = ""
        if token_estimates_scope == "all_sessions_recent" and breakdown_event_limit:
            _bounded_suffix = (
                f" · Across all sessions, recent {int(breakdown_event_limit):,} "
                "token-bearing events (not all-time)."
            )
        return {
            "available": tokens_in > 0 or tokens_out > 0,
            "reason": (
                f"Estimated from MCP tool call sizes (~4 chars/token). "
                f"Tokens in: ~{tokens_in:,} · Tokens out: ~{tokens_out:,} · Total: ~{tokens_in + tokens_out:,}"
                + _bounded_suffix
                if tokens_in > 0 or tokens_out > 0
                else "No token data yet. Token estimates will appear after MCP tool calls are recorded."
            ),
            "token_estimates": {
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "tokens_in_calls": int(token_estimates.get("tokens_in_calls", 0)),
                "tokens_out_calls": int(token_estimates.get("tokens_out_calls", 0)),
                "total": tokens_in + tokens_out,
            },
            # Scope labels — see TOKEN-TRUTH note above. Consumers (CLI,
            # web dashboard, partial manifests) MUST surface these when
            # rendering token figures so a bounded view is never read
            # as an all-time total.
            "token_estimates_scope": token_estimates_scope,
            "session_breakdown_scope": session_breakdown_scope,
            "breakdown_event_limit": breakdown_event_limit,
            "proxy_series": {
                "top_capabilities": top_capabilities,
                "top_action_kinds": top_actions,
                "event_breakdown": tool_breakdown,
                "intent_breakdown": intent_breakdown,
            },
            "session_breakdown": session_breakdown or [],
            "recent_event_count": len(recent_execution),
        }

    def dashboard_snapshot(
        self,
        project_root: Path,
        session_id: str | None = None,
        event_limit: int = 200,
        *,
        with_timings: bool = False,
        live_only: bool = False,
    ) -> dict[str, object]:
        """The operator dashboard snapshot (local worker/CLI and web gate).

        E78-B / Argus B2: the strike-ledger alarm is read FIRST, from its file
        outside aidocs.sqlite3, before any database read. Every DB-backed
        section is contained (a failing source becomes an empty value plus a
        named entry in degraded_state.section_errors), and if the snapshot
        still cannot be built a MINIMAL degraded snapshot is returned. Either
        way the alarm reaches the dashboard during a whole-database outage.
        """
        from .strike_ledger_alarm import read_alarm_safely

        ledger_alarm = read_alarm_safely(project_root)
        try:
            return self._dashboard_snapshot_body(
                project_root,
                session_id,
                event_limit,
                with_timings=with_timings,
                live_only=live_only,
                ledger_alarm=ledger_alarm,
            )
        except Exception as exc:  # noqa: BLE001 -- degraded, never an error page
            return _minimal_degraded_snapshot(
                session_id=session_id,
                live_only=live_only,
                ledger_alarm=ledger_alarm,
                error=exc,
            )

    def _dashboard_snapshot_body(
        self,
        project_root: Path,
        session_id: str | None,
        event_limit: int,
        *,
        with_timings: bool,
        live_only: bool,
        ledger_alarm: dict[str, object] | None,
    ) -> dict[str, object]:
        import time as _time

        _timings: dict[str, float] = {}
        # Argus B2: sections whose source failed, by name -> error.
        _section_errors: dict[str, str] = {}
        _raise = object()

        def _t(name: str, fn, default=_raise):
            """Time a section. With a ``default`` the section is CONTAINED: a
            failing source yields the default (called if callable) and is
            recorded in _section_errors instead of aborting the snapshot."""
            _t0 = _time.perf_counter()
            try:
                out = fn()
            except Exception as exc:  # noqa: BLE001 -- contained, and named
                if default is _raise:
                    raise
                _section_errors[name] = f"{type(exc).__name__}: {exc}"[:200]
                out = default() if callable(default) else default
            _timings[name] = round((_time.perf_counter() - _t0) * 1000, 3)
            return out

        runtime = self.runtime
        # Hot path: cheap (DB-only) freshness, NOT the full sha256 walk that
        # _code_freshness runs (~2.6s on the live tree). The bullet stays
        # truthful (known-stale flag / unparsed / poll-window) and points at
        # ai_index_status for a deep on-disk drift count. Bootstrap still uses
        # freshness_mode="deep".
        # PERF (2026-05-26): list_sessions runs FIRST so repo_summary can
        # consume the count via same-call reuse (session_count kwarg) and
        # skip its own duplicate directory walk. Net effect: one
        # list_sessions per refresh instead of two.
        managed_mode = _t(
            "managed_mode", lambda: runtime.hub.managed_mode.get_mode(project_root), dict
        )
        sessions = _t(
            "list_sessions", lambda: runtime.hub.sessions.list_sessions(project_root), list
        )
        from .agent_audit import connected_agents_audit

        connected_agents = _t(
            "connected_agents",
            lambda: connected_agents_audit(project_root),
            list,
        )
        # #210 slice-loads: a live_only call serves the on-change refresh and
        # computes ONLY the live sections (plans, execution, token_usage,
        # degraded_state, freezes). The heavy static reads (repo summary,
        # project overview, config entries/rbac, selected-session detail) are
        # skipped; the frontend merges the slice into its last full snapshot.
        repo_summary = (
            None
            if live_only
            else _t(
                "repo_summary",
                lambda: runtime.repo_summary(
                    project_root,
                    freshness_mode="cheap",
                    session_count=len(sessions),
                ),
                dict,
            )
        )
        selected_session_id = session_id
        # #1012 selection law: explicit wins; otherwise the managed-mode binding
        # is trusted ONLY when it names a session list_sessions can see. The
        # project singleton (get_mode without host identity) can outlive its
        # session (probe-593 on the live tree) — a binding that points at
        # nothing must not become the selection, or every per-session read
        # below raises FileNotFoundError and the whole dashboard dies.
        listed_ids = {item.session_id for item in sessions}
        # #1027 authority door: the binding may SELECT a session only when it
        # names one that could actually act. The list_sessions re-check below
        # stays -- it is NOT made redundant by the door: the door's staleness
        # test reads SQL membership, the guard reads what list_sessions can
        # actually open, and the dashboard dies on the second if it trusts
        # only the first.
        #
        # REFUSING TO SELECT IS NOT REFUSING TO NAME. `resolve_managed_session`
        # answers "" for a stale bind, which is right for SELECTION and wrong
        # for REPORTING: this surface exists to tell an operator WHICH session
        # the binding points at when that session is gone
        # (`managed_session_missing:<id>` — #1012). Taking the plain resolver
        # here silently degraded that to a bare "none", and
        # test_dashboard_json_survives_stale_managed_binding caught it on the
        # VPS. So the id is recovered from the refusal reason: never selected,
        # always named.
        # DISPLAY, NOT AUTHORITY (identity recut 2026-09-29, r0b1 dashboard
        # ruling). The dashboard is the operator's view: it has no window
        # identity, so the caller-authority door would answer "no caller" and
        # select nothing. A DISPLAY default may read the diagnostic state
        # fetched above (legacy singleton); it never feeds a gate. The
        # dashboard's own selectors (session_id) still win.
        from .managed_mode_service import judge_managed_state

        managed_sid, _managed_why = judge_managed_state(managed_mode, project_root)
        dangling_sid = ""
        if not managed_sid and _managed_why.startswith("stale_bind:"):
            dangling_sid = _managed_why.split(":", 1)[1]
        selection_reason = "none"
        if selected_session_id:
            selection_reason = "explicit"
        elif managed_sid:
            if managed_sid in listed_ids:
                selected_session_id = managed_sid
                selection_reason = "managed_binding"
            else:
                selection_reason = f"managed_session_missing:{managed_sid}"
        elif dangling_sid:
            selection_reason = f"managed_session_missing:{dangling_sid}"
        if not selected_session_id and len(sessions) == 1:
            selected_session_id = sessions[0].session_id
            selection_reason = "single_session"

        # Per-session ownership truth (batched, one query): which sessions have
        # a session-scoped owner grant in RBAC. Surfaced as owner_granted so the
        # list can badge "owned" — honest (a grant exists), never a fabricated
        # "degraded" for legacy sessions that simply predate the owner model.
        owned_session_ids: set[str] = set()
        try:
            from ._sqlite_connect import connect as _canonical_connect
            from .rbac_store import RBACStore as _RB

            _rdb = _RB().db_path(project_root)
            if _rdb.is_file():
                # read_only=True — a dashboard SELECT over RBAC grants. A
                # presentation path must never be able to write the authority
                # store, and read_only makes that sqlite's rule rather than a
                # convention. Also closes the #756 leak: `with
                # sqlite3.connect(p) as _c:` commits and never closes.
                with _canonical_connect(str(_rdb), read_only=True, row_factory=False) as _c:
                    _rows = _c.execute(
                        "SELECT DISTINCT scope_id FROM rbac_user_roles WHERE scope_type = 'session'",
                    ).fetchall()
                owned_session_ids = {str(r[0]) for r in _rows if r and r[0]}
        except Exception:
            owned_session_ids = set()

        session_cards = [
            {
                "session_id": item.session_id,
                "title": item.title,
                "status": item.status,
                "owner": item.owner,
                "goal": item.goal,
                "last_updated": item.last_updated,
                "selected": item.session_id == selected_session_id,
                "managed": item.session_id == str(managed_mode.get("session_id") or "").strip(),
                "owner_granted": item.session_id in owned_session_ids,
            }
            for item in sessions
        ]

        # Project-level conductor plans - EVERY session's lane graph (active OR
        # finished), not only the selected one, so a plan surfaces regardless of
        # which session the dashboard picked (per-session conductor state persists
        # after completion, so completed plans show too). Capped to bound the
        # per-refresh read cost on large projects.
        def _conductor_view(st: object) -> dict[str, object] | None:
            # plan_conductor_status returns a FLAT dict (lanes + runnable_lane_ids +
            # blocked_reasons at the top level), but the dashboard expects nested
            # conductor.graph.lanes + conductor.runnable. Reshape so the lane GRAPH
            # (which persists for finished plans) renders, with the live runnable/
            # blocked overlay applied where present. None when there are no lanes.
            if not isinstance(st, dict):
                return None
            lanes = st.get("lanes") or []
            if not lanes:
                return None
            return {
                "graph": {"lanes": lanes, "dependencies": st.get("dependencies") or {}},
                "runnable": {
                    "runnable_lane_ids": st.get("runnable_lane_ids") or [],
                    "blocked_reasons": st.get("blocked_reasons") or {},
                },
            }

        def _collect_project_plans() -> list[dict[str, object]]:
            out: list[dict[str, object]] = []
            for _it in sessions[:60]:
                _sid = _it.session_id
                try:
                    _view = _conductor_view(runtime.plan_conductor_status(project_root, _sid))
                    if not _view:
                        continue
                    out.append(
                        {
                            "session_id": _sid,
                            "title": _it.title,
                            "status": _it.status,
                            "conductor": _view,
                        }
                    )
                except Exception:
                    continue
            return out

        project_plans = _t("project_plans", _collect_project_plans, list)

        selected_session: dict[str, object] | None = None
        # Execution queries are scoped strictly to the session the user picked.
        # "All Sessions" (session_id=None) returns unfiltered events. Managed mode
        # is a separate concern and must not influence this query.
        exec_session_filter = session_id
        execution_summary = _t(
            "execution_summary",
            lambda: runtime.hub.execution.query_execution_summary(
                project_root,
                session_id=exec_session_filter,
            ),
            dict,
        )
        recent_execution = _t(
            "recent_execution",
            lambda: runtime.hub.execution.query_last_execution(
                project_root,
                session_id=exec_session_filter,
                limit=event_limit,
            ),
            list,
        )
        # LIVE-NUMBERS (2026-11-15): the default Live/Events stream. Same cap,
        # quiet rows (MECHANICAL heartbeats, consul park bookkeeping, passed
        # boundary checks) filtered IN SQL so the cap buys signal rows.
        # ``recent`` stays the unfiltered feed behind the "show mechanical"
        # toggle. Every row carries ``display_class`` from the one rule.
        recent_signal = _t(
            "recent_signal",
            lambda: runtime.hub.execution.query_last_execution(
                project_root,
                session_id=exec_session_filter,
                limit=event_limit,
                exclude_quiet=True,
            ),
            list,
        )
        _annotate_display_class(recent_execution)
        _annotate_display_class(recent_signal)
        if selected_session_id and not live_only:
            try:
                selected_session = self._dashboard_selected_session(
                    project_root,
                    selected_session_id,
                    execution_summary=execution_summary,
                    conductor_view=_conductor_view,
                    timed=_t,
                )
            except (FileNotFoundError, OSError) as exc:
                # #1012 degrade, never crash: an explicit --session (or a
                # binding that slipped past the list check) naming a session
                # whose files are gone renders as a missing card; every other
                # section of the snapshot still paints.
                selection_reason = f"session_missing:{selected_session_id}"
                selected_session = {
                    "missing": True,
                    "session_id": selected_session_id,
                    "path": str(getattr(exc, "filename", None) or exc),
                    "error": f"{type(exc).__name__}: {exc}",
                }
            except Exception as exc:  # noqa: BLE001 -- Argus B2: contained
                _section_errors["selected_session"] = f"{type(exc).__name__}: {exc}"[:200]
                selected_session = {
                    "unavailable": True,
                    "session_id": selected_session_id,
                    "error": f"{type(exc).__name__}: {exc}",
                }

        effective_config = (
            None
            if live_only
            else _t(
                "effective_config",
                lambda: runtime.effective_config(project_root, session_id=selected_session_id),
                None,
            )
        )
        project_overview = (
            None
            if live_only
            else _t(
                "project_overview",
                lambda: self.build_project_overview(
                    project_root,
                    repo_summary=repo_summary,
                    selected_session_id=selected_session_id,
                ),
                None,
            )
        )
        # SEC-005 (2026-04-23): surface degraded_state for the selected
        # session so the dashboard top bar + right-panel strip render
        # the red badge without a second MCP round-trip. Clean state
        # when no session is selected (nothing to be degraded about).
        degraded_state: dict[str, object] = {
            "degraded": False,
            "reason": "",
            "degraded_at": "",
            "last_failure_event_id": "",
        }
        if selected_session_id:
            try:
                degraded_state = runtime.hub.query_gate.get_degraded_state(
                    project_root,
                    selected_session_id,
                )
            except Exception as exc:  # noqa: BLE001 -- unknown is not healthy
                # E78-B: an unreadable flag must not render as a green badge.
                degraded_state = {
                    "degraded": True,
                    "reason": f"degraded state unreadable: {type(exc).__name__}: {exc}"[:160],
                    "degraded_at": "",
                    "last_failure_event_id": "",
                }
        # E78-B: the strike-ledger alarm lives in a file OUTSIDE aidocs.sqlite3
        # and was read FIRST (dashboard_snapshot); fold it in project-wide,
        # whichever session is selected.
        from .strike_ledger_alarm import merge_alarm

        _base_degraded = merge_alarm(degraded_state, ledger_alarm)
        degraded_state = _fold_section_errors(_base_degraded, _section_errors)
        # GATE LIVENESS — the Empire's literal requirement: log in, stamp a
        # session, and SEE whether the security gate is actually running.
        # Before this, the dashboard could show a perfectly green, perfectly
        # UNGOVERNED session (hook declining itself on package drift; hooks not
        # firing; the NLP security surface dead). snapshot_gate_health never
        # raises and NEVER fabricates green — a computation it cannot complete
        # reports UNKNOWN, and unknown renders as a WARNING, not a pass. The
        # belt-and-braces except here keeps that floor even if the import
        # itself fails: the section is always present and never lies.
        try:
            gate_health = _t(
                "gate_health",
                lambda: __import__(
                    "aidocs_mcp.gate_health", fromlist=["snapshot_gate_health"]
                ).snapshot_gate_health(project_root),
            )
        except Exception as exc:  # noqa: BLE001 — unknown, never absent, never green
            gate_health = {
                "status": "unknown",
                "reason": f"gate health unavailable: {type(exc).__name__}: {exc}",
                "probes": {},
            }
        freezes = _t("freezes", lambda: self._dashboard_freezes(project_root), list)
        token_usage = _t(
            "token_usage",
            lambda: self.dashboard_token_usage(
                execution_summary,
                recent_execution,
                session_breakdown=execution_summary.get("session_breakdown"),
            ),
            dict,
        )
        degraded_state = _fold_section_errors(_base_degraded, _section_errors)
        _recent_partial_live = len(recent_execution) >= event_limit
        if live_only:
            return {
                "live_only": True,
                "selected_session_id": selected_session_id,
                "selection_reason": selection_reason,
                "connected_agents": connected_agents,
                "plans": project_plans,
                "degraded_state": degraded_state,
                "gate_health": gate_health,
                "freezes": freezes,
                "execution": {
                    "summary": execution_summary,
                    "recent": recent_execution,
                    "recent_signal": recent_signal,
                    "recent_limit": event_limit,
                    "recent_partial": _recent_partial_live,
                },
                "token_usage": token_usage,
            }
        config_entries = _t(
            "config_entries",
            lambda: self.dashboard_config_entries(project_root, selected_session_id),
            list,
        )
        config_bash_policy = _t(
            "config_bash_policy",
            lambda: self.dashboard_bash_policy(project_root, selected_session_id),
            dict,
        )
        config_rbac = _t("config_rbac", lambda: self.dashboard_rbac(project_root), dict)
        config_judge_overrides = _t(
            "config_judge_overrides",
            lambda: self.dashboard_judge_overrides(project_root, selected_session_id),
            dict,
        )
        sticky_grants = _t(
            "sticky_grants",
            lambda: self.dashboard_sticky_grants(project_root, selected_session_id),
            dict,
        )
        _recent_partial = len(recent_execution) >= event_limit
        degraded_state = _fold_section_errors(_base_degraded, _section_errors)
        # Explicit partiality manifest for the first-paint scoping: which sections
        # are a lighter/cheaper view than the deepest available. All sections NOT
        # listed here are complete. Truth-preserving: nothing here is fabricated —
        # it tells the consumer where to ask for more.
        partial = {
            "repo_freshness_check": str((repo_summary or {}).get("freshness_check") or "cheap"),
            "repo_freshness_note": (
                "dashboard uses the cheap poll-based index-freshness signal "
                "(known-stale flag / unparsed / poll-window); a deep on-disk "
                "sha256 drift count is available via ai_index_status"
            ),
            "execution_recent_partial": _recent_partial,
            "execution_recent_limit": event_limit,
        }
        snapshot: dict[str, object] = {
            "project": project_overview,
            "managed_mode": managed_mode,
            "sessions": session_cards,
            "connected_agents": connected_agents,
            "selected_session_id": selected_session_id,
            # #1012: why this session (or none) is selected —
            # explicit | managed_binding | single_session |
            # managed_session_missing:<id> | session_missing:<id> | none
            "selection_reason": selection_reason,
            "selected_session": selected_session,
            # Every conductor plan in the project (active + finished), independent
            # of the selected session - rendered so a plan is never hidden just
            # because a different session is picked in the dashboard.
            "plans": project_plans,
            "degraded_state": degraded_state,
            # Gate liveness (see the computation above): is the security gate
            # actually running? ok / degraded / unknown — never a fake green.
            "gate_health": gate_health,
            # Canonical approval cards for every pending freeze/escalation —
            # the dashboard freeze surface renders these (compact rows +
            # verbose detail), never a parallel free-form format.
            "freezes": freezes,
            "execution": {
                "summary": execution_summary,
                "recent": recent_execution,
                # Same cap, quiet rows excluded (see recent_signal above).
                "recent_signal": recent_signal,
                # The recent feed is the most-recent N events, capped at
                # event_limit — it is a PARTIAL view, never the full history.
                # recent_partial=True ⇒ the cap was hit and older events exist;
                # request them with a larger event_limit.
                "recent_limit": event_limit,
                "recent_partial": _recent_partial,
            },
            "token_usage": token_usage,
            "config": {
                "project_config_path": str(project_root / ".MEMORY" / ".index" / "aidocs.sqlite3"),
                "session_config_path": "",
                "effective": effective_config,
                "entries": config_entries,
                "bash_policy": config_bash_policy,
                "rbac": config_rbac,
                "judge_overrides": config_judge_overrides,
                "available_edit_modes": available_config_edit_modes("release"),
            },
            # Backlog #21: active sticky grants for the selected session —
            # the always-visible sticky-perms indicator reads this.
            "sticky_grants": sticky_grants,
            "partial": partial,
        }
        if with_timings:
            # Additive, opt-in diagnostic field (default off → response byte-
            # identical for existing callers). Never affects any section's truth.
            snapshot["_section_timings_ms"] = dict(sorted(_timings.items(), key=lambda kv: -kv[1]))
        return snapshot

    def _dashboard_selected_session(
        self,
        project_root: Path,
        selected_session_id: str,
        *,
        execution_summary: dict[str, object],
        conductor_view,
        timed,
    ) -> dict[str, object]:
        """The selected-session detail block of dashboard_snapshot. Every
        per-session file read lives here so the caller can catch a missing
        session (FileNotFoundError/OSError) in ONE place (#1012)."""
        runtime = self.runtime
        session = timed(
            "session_read",
            lambda: runtime.hub.sessions.read_session(project_root, selected_session_id),
        )
        context = timed(
            "session_context_read",
            lambda: runtime.hub.sessions.read_context(project_root, selected_session_id),
        )
        plan = timed(
            "session_plan_read",
            lambda: runtime.hub.sessions.read_plan(project_root, selected_session_id),
        )
        handoff_steps = timed(
            "session_handoff_read",
            lambda: runtime.hub.sessions.read_handoff_steps(project_root, selected_session_id),
        )
        compliance = timed(
            "compliance",
            lambda: self.session_compliance_summary(
                project_root,
                selected_session_id,
                session=session,
                plan=plan,
                handoff_steps=handoff_steps,
                execution_summary=execution_summary,
            ),
        )
        conductor: dict[str, object] | None = None
        conductor_error: str | None = None
        if getattr(plan, "lanes", None):
            try:
                conductor = timed(
                    "conductor",
                    lambda: conductor_view(runtime.plan_conductor_status(project_root, selected_session_id)),
                )
            except Exception as exc:
                conductor_error = str(exc)
        session_overview = timed(
            "session_overview",
            lambda: self.build_session_overview(
                session_id=selected_session_id,
                session_sections=session.sections,
                context_sections=context.sections,
                handoff_steps=handoff_steps,
                compliance=compliance,
            ),
        )
        plan_overview = timed(
            "plan_overview",
            lambda: self.build_plan_overview(
                session_id=selected_session_id,
                plan_path=str(plan.path),
                plan_sections=plan.sections,
                has_lanes=bool(getattr(plan, "lanes", None)),
            ),
        )
        return {
            "session": {
                "session_id": session.session_id,
                "path": str(session.path),
                "sections": session.sections,
            },
            "context": {"path": str(context.path), "sections": context.sections},
            "overview": session_overview,
            "plan_overview": plan_overview,
            "compliance": compliance,
            "handoff_steps": handoff_steps,
            "conductor": conductor,
            "conductor_error": conductor_error,
        }

    def _dashboard_freezes(
        self,
        project_root: Path,
    ) -> list[dict[str, object]]:
        """Pending escalations rendered as canonical approval cards
        (compact row + verbose detail + structured fields). One source of
        truth shared with the live freeze prompt — no parallel format.
        """
        from .escalation_store import EscalationStore
        from .freeze_service import (
            _card_state,
            card_from_escalation,
            render_approval_card,
        )

        rows: list[dict[str, object]] = []
        try:
            pending = EscalationStore().list_pending(project_root)
        except Exception:
            return rows
        for req in pending:
            try:
                card = card_from_escalation(req)
                rows.append(
                    {
                        "request_id": card.request_id,
                        "compact": render_approval_card(card, "compact"),
                        "verbose": render_approval_card(card, "verbose"),
                        "approval_card": _card_state(
                            card,
                            "awaiting_self_approve",
                        )["approval_card"],
                    },
                )
            except Exception:
                continue
        return rows

    def session_compliance_summary(
        self,
        project_root: Path,
        session_id: str,
        *,
        session: object | None = None,
        plan: object | None = None,
        handoff_steps: list[dict[str, object]] | None = None,
        execution_summary: dict[str, object] | None = None,
    ) -> dict[str, object]:
        # PERF (2026-05-26): kw-only prefetch params let dashboard_snapshot reuse
        # the values it already computed in the same call instead of re-reading
        # session/plan/handoff files and re-running query_execution_summary.
        # Other callers (resume bundle, orchestrator, session tools, the
        # runtime_service wrapper) pass nothing and get identical behavior via
        # the lazy fallback fetches below — no truth change.
        runtime = self.runtime
        if session is None:
            session = runtime.hub.sessions.read_session(project_root, session_id)
        if plan is None:
            plan = runtime.hub.sessions.read_plan(project_root, session_id)
        if handoff_steps is None:
            handoff_steps = runtime.hub.sessions.read_handoff_steps(project_root, session_id)
        # #1223: session activity lives in execution_events (no journal.md).
        journal = runtime.hub.execution.session_activity(project_root, session_id, last_n=20)
        if execution_summary is None:
            execution_summary = runtime.hub.execution.query_execution_summary(
                project_root,
                session_id=session_id,
            )

        status_values = runtime._clean_bullets(session.sections.get("Status", []))
        task_open = any(value == "active" for value in status_values)
        partial_goals = runtime._clean_bullets(plan.sections.get("Partial Goals", []))
        upcoming = runtime._clean_bullets(session.sections.get("Upcoming", []))
        actionable_steps = [
            step
            for step in handoff_steps
            if str(step.get("status")) in {"open", "reset", "failed", "stale"}
        ]

        # ISO-8601 UTC observed_at strings sort chronologically.
        latest_journal_at = max(
            (str(entry.get("timestamp") or "") for entry in journal),
            default="",
        ) or None

        journal_coverage = runtime.hub.execution.session_journal_coverage_summary(
            project_root,
            session_id,
        )
        latest_work_ts = None
        latest_work_text = str(journal_coverage.get("latest_meaningful_event_at") or "").strip()
        if latest_work_text:
            try:
                latest_work_ts = datetime.strptime(latest_work_text, "%Y-%m-%d %H:%M:%S")
            except Exception:
                latest_work_ts = None

        logging_debt = bool(journal_coverage.get("logging_debt"))
        summary = {
            "task_open": task_open,
            "logging_debt": logging_debt,
            "actionable_step_count": len(actionable_steps),
            "partial_goal_count": len(partial_goals),
            "upcoming_count": len(upcoming),
            "execution_events": int(execution_summary.get("total_events", 0)),
            "latest_work_event_at": latest_work_ts.strftime("%Y-%m-%d %H:%M:%S")
            if latest_work_ts
            else None,
            "latest_journal_at": latest_journal_at,
            "journal_coverage": journal_coverage,
            "warnings": [],
        }
        warnings: list[str] = []
        if task_open:
            warnings.append("task remains open")
        if logging_debt:
            warnings.append("work occurred after the latest journal entry")
        if actionable_steps:
            warnings.append(f"{len(actionable_steps)} actionable handoff steps remain")
        summary["warnings"] = warnings
        return summary

    def build_project_overview(
        self,
        project_root: Path,
        *,
        repo_summary: dict[str, object] | None,
        selected_session_id: str | None = None,
        stage: str | None = None,
        ready: bool | None = None,
    ) -> dict[str, object]:
        runtime = self.runtime
        summary = (
            repo_summary if isinstance(repo_summary, dict) else runtime.repo_summary(project_root)
        )
        return {
            "project_name": summary.get("project_name") or project_root.name,
            "project_root": summary.get("project_root") or str(project_root),
            "code_file_count": int(summary.get("code_files") or 0),
            "module_count": int(summary.get("modules") or 0),
            "schema_entity_count": int(summary.get("schema_entities") or 0),
            "session_count": int(summary.get("sessions") or 0),
            "selected_session_id": selected_session_id,
            "artifact_catalog": self.project_artifact_catalog(project_root),
            "stage": stage,
            "ready": ready,
        }

    def project_artifact_catalog(self, project_root: Path) -> dict[str, dict[str, object]]:
        runtime = self.runtime
        return {
            "skill_provider_registry": {
                "path": str(runtime.hub.skills.external_provider_registry_path(project_root)),
                "classification": "config",
                "legacy_paths": [
                    str(runtime.hub.skills.legacy_external_provider_registry_path(project_root)),
                ],
            },
            "aidocs_managed": {
                "path": str(runtime.hub.managed_mode.config_path(project_root)),
                "classification": "runtime_binding_state",
            },
            "workflow_actions": {
                "path": str(runtime.hub.workflow.config_path(project_root)),
                "classification": "compiled_runtime_artifact",
            },
        }

    def result_artifacts_root(self, project_root: Path, session_id: str | None = None) -> Path:
        if session_id:
            return self.runtime.hub.sessions.session_path(project_root, session_id) / "artifacts"
        return project_root / ".MEMORY" / ".runtime" / "artifacts"

    def write_result_artifact(
        self,
        project_root: Path,
        *,
        payload: object,
        artifact_name: str,
        session_id: str | None = None,
    ) -> dict[str, object]:
        """Store a tool result artifact in SQLite instead of JSON files."""
        slug = re.sub(r"[^a-z0-9_-]+", "-", artifact_name.strip().lower()).strip("-")
        if not slug:
            slug = "result"
        artifact_id = f"{slug}-{uuid4().hex[:12]}"
        serialized = json.dumps(payload, indent=2, sort_keys=True, default=str)
        size_bytes = len(serialized.encode("utf-8"))

        # Store in SQLite
        try:
            from ._sqlite_connect import connect as _canonical_connect

            db_path = project_root / ".MEMORY" / ".index" / "aidocs.sqlite3"
            db_path.parent.mkdir(parents=True, exist_ok=True)
            # RUNTIME (the default). A result artifact is a large tool payload
            # spilled out of the response; the except-branch below already
            # falls back to writing the SAME bytes to a JSON file, so this
            # store is explicitly not the only copy and losing the last commit
            # to a power cut costs a cached payload, never an authorisation.
            # This is also the write that spills on the hot tool-result path,
            # so it is exactly where synchronous=NORMAL's 8-10x lands.
            conn = _canonical_connect(str(db_path), row_factory=False)
            conn.execute(
                """CREATE TABLE IF NOT EXISTS result_artifacts (
                    artifact_id TEXT PRIMARY KEY,
                    artifact_name TEXT NOT NULL,
                    session_id TEXT,
                    payload TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                )""",
            )
            from datetime import datetime

            conn.execute(
                "INSERT INTO result_artifacts (artifact_id, artifact_name, session_id, payload, size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    artifact_id,
                    artifact_name,
                    session_id,
                    serialized,
                    size_bytes,
                    datetime.now(UTC).isoformat(),
                ),
            )
            conn.commit()
            conn.close()
        except Exception:
            # Fallback: write to file if SQLite fails
            artifacts_root = self.result_artifacts_root(project_root, session_id)
            target_dir = artifacts_root / "mcp-results"
            target_dir.mkdir(parents=True, exist_ok=True)
            path = target_dir / f"{artifact_id}.json"
            path.write_text(serialized + "\n", encoding="utf-8")

        return {
            "artifact_id": artifact_id,
            "artifact_path": f".MEMORY/.index/aidocs.sqlite3#{artifact_id}",
            "artifact_kind": "json",
            "size_bytes": size_bytes,
            "session_id": session_id,
        }


    def build_artifact_backed_result(
        self,
        project_root: Path,
        *,
        inline_summary: str,
        payload: object,
        artifact_name: str,
        session_id: str | None = None,
        structured_summary: dict[str, object] | None = None,
    ) -> dict[str, object]:
        artifact = self.write_result_artifact(
            project_root,
            payload=payload,
            artifact_name=artifact_name,
            session_id=session_id,
        )
        structured_content: dict[str, object] = {
            **(structured_summary or {}),
            "artifact": artifact,
        }
        return {
            "content": (
                f"{inline_summary}\nFull payload saved to artifact: `{artifact['artifact_path']}`."
            ),
            "structuredContent": structured_content,
        }

    def build_session_overview(
        self,
        *,
        session_id: str | None,
        session_sections: dict[str, list[str]] | None,
        context_sections: dict[str, list[str]] | None,
        handoff_steps: list[dict[str, object]] | None,
        compliance: dict[str, object] | None,
    ) -> dict[str, object]:
        runtime = self.runtime
        session_sections = session_sections if isinstance(session_sections, dict) else {}
        context_sections = context_sections if isinstance(context_sections, dict) else {}
        titles = runtime._clean_bullets(session_sections.get("Title", []))
        statuses = runtime._clean_bullets(session_sections.get("Status", []))
        goals = runtime._clean_bullets(session_sections.get("Goal", []))
        owners = runtime._clean_bullets(session_sections.get("Owner", []))
        relevant_files = runtime._clean_bullets(context_sections.get("Relevant Files", []))
        actionable_handoff_step_count = len(
            [
                step
                for step in (handoff_steps or [])
                if str(step.get("status") or "") in {"open", "reset", "failed", "stale"}
            ],
        )
        journal_coverage = (
            (compliance or {}).get("journal_coverage")
            if isinstance((compliance or {}).get("journal_coverage"), dict)
            else {}
        )
        return {
            "session_id": session_id,
            "title": titles[0] if titles else None,
            "status": statuses[0] if statuses else None,
            "goal": goals[0] if goals else None,
            "owner": owners[0] if owners else None,
            "relevant_file_count": len(relevant_files),
            "actionable_handoff_step_count": actionable_handoff_step_count,
            "logging_debt": bool((compliance or {}).get("logging_debt")),
            "meaningful_event_count_since_journal": int(
                journal_coverage.get("meaningful_event_count_since_journal") or 0,
            ),
            "latest_meaningful_event_at": journal_coverage.get("latest_meaningful_event_at"),
        }

    def build_skills_overview(
        self,
        *,
        session_id: str | None,
        selected_skills: dict[str, object] | None,
        active_skills: list[str] | None,
        imported_skill_state: dict[str, object] | None,
        skill_trigger_state: dict[str, object] | None,
    ) -> dict[str, object]:
        selected = [str(item) for item in (selected_skills or {}).get("selected_skills", [])]
        active = [str(item) for item in (active_skills or [])]
        override_modes: dict[str, str] = {}
        triggered = (
            (skill_trigger_state or {}).get("triggered")
            if isinstance(skill_trigger_state, dict)
            else []
        )
        runtime_owned_capabilities = [
            item
            for item in ((skill_trigger_state or {}).get("runtime_owned_capabilities") or [])
            if isinstance(item, dict)
        ]
        if isinstance(triggered, list):
            for item in triggered:
                if not isinstance(item, dict):
                    continue
                if isinstance(item.get("runtime_owned_capability"), dict):
                    continue
                skill_id = str(item.get("skill_id") or "")
                override_mode = str(item.get("override_mode") or "").strip()
                if skill_id and override_mode:
                    override_modes[skill_id] = override_mode
        return {
            "session_id": session_id,
            "selected_skills": selected,
            "selected_skill_count": len(selected),
            "active_skills": active,
            "active_skill_count": len(active),
            "runtime_owned_capabilities": runtime_owned_capabilities,
            "runtime_owned_capability_count": len(runtime_owned_capabilities),
            "provider_state": (imported_skill_state or {}).get("provider_state"),
            "provider_states": (imported_skill_state or {}).get("provider_states") or {},
            "override_modes": override_modes,
        }

    def build_default_plan_overview(
        self,
        *,
        session_id: str,
        end_goal: str | None = None,
    ) -> dict[str, object]:
        return {
            "session_id": session_id,
            "plan_path": None,
            "progress": "0/0",
            "completed_count": 0,
            "incomplete_count": 0,
            "next_step": None,
            "purpose": None,
            "end_goal": end_goal,
            "has_lanes": False,
        }

    def build_plan_overview(
        self,
        *,
        session_id: str,
        plan_path: str | None,
        plan_sections: dict[str, list[str]] | None,
        has_lanes: bool,
    ) -> dict[str, object]:
        runtime = self.runtime
        sections = plan_sections if isinstance(plan_sections, dict) else {}
        completed: list[str] = []
        incomplete: list[str] = []
        for lines in sections.values():
            for line in lines:
                parsed = runtime._parse_plan_checkbox_line(line)
                if not parsed:
                    continue
                text = str(parsed["text"])
                if parsed["status"] == "completed":
                    completed.append(text)
                else:
                    incomplete.append(text)
        total = len(completed) + len(incomplete)
        progress = f"{len(completed)}/{total}" if total > 0 else "0/0"
        end_goals = runtime._clean_bullets(sections.get("End Goal", []))
        purposes = runtime._clean_bullets(sections.get("Purpose", []))
        return {
            "session_id": session_id,
            "plan_path": plan_path,
            "progress": progress,
            "completed_count": len(completed),
            "incomplete_count": len(incomplete),
            "next_step": incomplete[0] if incomplete else None,
            "purpose": purposes[0] if purposes else None,
            "end_goal": end_goals[0] if end_goals else None,
            "has_lanes": has_lanes,
        }
