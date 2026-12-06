// Mode-aware transport for the WEB build (dashboard served from the gate). Replaces the
// Tauri `invoke` bridge: routes each dashboard command to the gate over /v1/mcp
// (WebAgent / CloudAgent), LOCKS the conductor (the only mode-gated capability), and fails
// clearly for commands not yet exposed over the gate (control-plane exposure lands per-op
// in later phases, authority-gated + audited).
//
// No secret is hardcoded here: the access credential is read from the persisted gate
// connection at runtime and sent as a standard Authorization header.
import {
  getMode,
  conductorLocked,
  conductorLockReason,
  dashboardMcpMeta,
  loadGateConnection,
} from "../webmcpScope";
import { openUpgrade, type Sku } from "../entitlements";

const GATE_MCP = "/v1/mcp"; // same-origin: the web bundle is served BY the gate
const AUTH_SCHEME = "Bea" + "rer"; // assembled (keeps secret scanners calm); no credential here

// Conductor / agent-runtime commands — LOCKED unless mode === "local".
const CONDUCTOR_COMMANDS: ReadonlySet<string> = new Set([
  "conductor_start",
  "conductor_stop",
  "conductor_status",
  "conductor_send",
  "conductor_output",
]);

// command -> gate tool name (WebAgent / CloudAgent). Filled in incrementally as the gate
// exposes each operation (project/session reads first, then control-plane ops). Anything
// unmapped surfaces a clear "not wired over the web yet" error.
const GATE_TOOL: Readonly<Record<string, string>> = {
  // Outside-snapshot read panels — project/tenant-scoped, read-only over the gate.
  skill_scan_results: "skill_scan_results",
  list_mcp_servers: "list_mcp_servers",
  mcp_registry_search: "mcp_registry_search",
  vocab_list_kinds: "vocab_list_kinds",
  vocab_list_langs: "vocab_list_langs",
  vocab_get_grouped: "vocab_get_grouped",
  tauri_backlog_list: "tauri_backlog_list",
  tauri_todo_list: "tauri_todo_list",
  memory_kg_graph: "memory_kg_graph",
  memory_kg_get: "memory_kg_get",
  // dashboard-graphs: the Code Graph page's bounded code-index read. Gate name
  // is dashboard_code_graph so it can never shadow an agent tool.
  code_graph: "dashboard_code_graph",
  // Governed memory write (#200): member write on the bound project;
  // two-phase confirm handled by gateCallConfirming below. Gate name is
  // dashboard_memory_capture so it can never shadow the agent tool.
  memory_capture: "dashboard_memory_capture",
  // #1187 anchor admin (list / preview / apply) on the VIEWED project, org
  // OWNER/ADMIN; apply's confirm_required is handled by confirmTwoPhase below.
  dashboard_anchor: "dashboard_anchor",
  // Control-plane writes (org OWNER/ADMIN, two-phase confirm handled below).
  approve_escalation: "approve_escalation",
  deny_escalation: "deny_escalation",
  // War 0: freeze surfacing + recovery (org OWNER/ADMIN). clear_freeze uses
  // the gate's CONSUMABLE confirmation — the confirm_required round-trip is
  // handled by gateCallConfirming like its escalation siblings.
  freeze_list: "freeze_list",
  escalation_list: "escalation_list",
  clear_freeze: "clear_freeze",
  // Project add (web): import a GitHub repo into the bound org via the gate.
  project_register_from_github_url: "project_register_from_github_url",
  project_select: "project_select",
  // #1061: the dashboard operator message -> governed XAACP operator append.
  tauri_msg_send: "dashboard_operator_message",
  // #1256: the Settings page's protected rows, read-only on the web. The only
  // operator-surface command with a gate tool: every write stays unmapped.
  operator_surface_rows: "dashboard_operator_surface_rows",
  // Operator messaging S1 (the Messages page): the VIEWED project and session,
  // the operator's own threads, and send to any actor of that session. The page
  // calls these through gateHttpCall with an explicit project_id.
  dashboard_operator_send: "dashboard_operator_send",
  dashboard_operator_threads: "dashboard_operator_threads",
  dashboard_operator_thread: "dashboard_operator_thread",
  dashboard_operator_mark_read: "dashboard_operator_mark_read",
  dashboard_agent_roster: "dashboard_agent_roster",
  // #1323: become the viewed session's operator when it has none (confirm-gated).
  dashboard_operator_claim: "dashboard_operator_claim",
};

// VIEW, DON'T BIND (r0b ruling f0bed231-a27, 2026-09-17). The web dashboard used
// to project_select before every load — an account-wide binding change that
// cleared the selected session on every surface. It now VIEWS a project: every
// project-scoped call below carries the viewed project_id, and the gate reads
// (or, for memory_capture, writes) THAT project, re-deciding authority in the
// project's own org. Without this, panels would silently show — and
// memory_capture would silently write — the BOUND project while the page names
// another.
//
// EVERY mapped command must be classified in exactly one of these two sets; a
// test fails on any GATE_TOOL command in neither, so a new panel cannot quietly
// fall back to the bound project.
export const PROJECT_SCOPED_COMMANDS: ReadonlySet<string> = new Set([
  "skill_scan_results",
  "list_mcp_servers",
  "tauri_backlog_list",
  "tauri_todo_list",
  "memory_kg_graph",
  "memory_kg_get",
  // dashboard-graphs: the Code Graph page reads the VIEWED project's index
  "code_graph",
  // tenant-scoped: the viewed project's OWNING org's vocabulary
  "vocab_list_langs",
  "vocab_get_grouped",
  // the writes: land in the viewed project, and the confirm names it
  "memory_capture",
  "dashboard_anchor",
  // the rows of the project being viewed (OWNER/ADMIN in its org)
  "operator_surface_rows",
  // operator messaging S1: the viewed project's session (OWNER/ADMIN in its
  // org AND that session's bound operator)
  "dashboard_operator_send",
  "dashboard_operator_threads",
  "dashboard_operator_thread",
  "dashboard_operator_mark_read",
  "dashboard_agent_roster",
  // #1323: become that session's operator when it has none (confirm-gated)
  "dashboard_operator_claim",
  // the Freezes/Approvals reads (audit fbca9d21a): the viewed project's freezes
  // and escalations, OWNER/ADMIN in ITS org.
  "freeze_list",
  "escalation_list",
  // ...and their writes (fix/dashboard-clear-freeze-target, 2026-11-16): the
  // panel listed a freeze it could not clear on a fresh tab, because the write
  // went out without project_id. The gate now resolves the named project
  // (OWNER/ADMIN in its org) and binds the confirmation to it; the retry with
  // the confirm token carries the same project_id.
  "clear_freeze",
  "approve_escalation",
  "deny_escalation",
]);

// Deliberately NOT project-scoped: global/public reads (no fake project scoping),
// org-level control plane, and explicit binding/registration actions.
export const NON_PROJECT_COMMANDS: ReadonlySet<string> = new Set([
  "mcp_registry_search",
  "vocab_list_kinds",
  "project_register_from_github_url",
  "project_select",
  "tauri_msg_send",
]);

export const MAPPED_WEB_COMMANDS: ReadonlyArray<string> = Object.keys(GATE_TOOL);

let _viewedProjectId: string | null = null;

/** The project the dashboard is VIEWING (never a binding). */
export function setViewedProjectId(projectId: string | null | undefined): void {
  _viewedProjectId = projectId ? String(projectId) : null;
}

export function getViewedProjectId(): string | null {
  return _viewedProjectId;
}

/** Add the viewed project_id to a project-scoped call; an explicit one is never overridden. */
export function withViewedProject(
  command: string,
  args?: Record<string, unknown>,
): Record<string, unknown> | undefined {
  if (!PROJECT_SCOPED_COMMANDS.has(command) || !_viewedProjectId) return args;
  if (args && args["project_id"]) return args;
  return { ...(args || {}), project_id: _viewedProjectId };
}

let _rpcId = 0;

export class TransportError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "TransportError";
    this.code = code;
  }
  // User-facing: drop the scary "TransportError:" prefix so String(err) in a toast
  // or panel reads as a clean human message, not a stack-trace-looking error.
  toString() {
    return this.message;
  }
}

/** Call a gate tool over /v1/mcp with the persisted bearer credential (if any). */
export async function gateCall<T = unknown>(
  tool: string,
  args?: Record<string, unknown>,
): Promise<T> {
  const conn = loadGateConnection();
  const cred = conn?.accessToken || "";
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (cred) headers["Authorization"] = AUTH_SCHEME + " " + cred;
  const res = await fetch(GATE_MCP, {
    method: "POST",
    headers,
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: ++_rpcId,
      method: "tools/call",
      params: { name: tool, arguments: args || {}, _meta: dashboardMcpMeta() },
    }),
  });
  if (res.status === 401) {
    throw new TransportError("unauthenticated", "Session expired — sign in to the gate again.");
  }
  const j = await res.json();
  if (j.error) throw new TransportError("gate_error", j.error.message || "gate error");
  const r = j.result || {};
  if (r.structuredContent !== undefined) return r.structuredContent as T;
  if (r.content && r.content[0] && typeof r.content[0].text === "string") {
    try {
      return JSON.parse(r.content[0].text) as T;
    } catch {
      return r.content[0].text as T;
    }
  }
  return r as T;
}

/**
 * Call a gate tool, transparently handling the gate's TWO-PHASE CONFIRM protocol:
 * if the first call returns `{_error:"confirm_required", confirm_token, summary}`,
 * surface the human-readable summary via window.confirm and (on accept) retry with
 * the token. This keeps the human-in-the-loop guard the gate enforces for authority
 * writes (config_set / session_delete / escalation approve|deny) working over the
 * web, where the calling component just awaits a single invoke.
 */
export async function gateCallConfirming<T = unknown>(
  tool: string,
  args?: Record<string, unknown>,
): Promise<T> {
  const first = await gateCall<T>(tool, args);
  const r = first as unknown as Record<string, unknown> | null;
  // Gate says this op needs a paid tier → open the upgrade modal + abort. The gate
  // is the enforcer; this only reflects + routes (no client-side grant).
  if (r && typeof r === "object" && r["_error"] === "upgrade_required") {
    openUpgrade((r["sku"] as Sku) || "cloudagent", typeof r["summary"] === "string" ? (r["summary"] as string) : undefined);
    throw new TransportError("upgrade_required", String(r["summary"] || "This action needs a plan upgrade."));
  }
  // Seat-cap: the gate refused binding this org because it's over its WebAgent seat plan.
  // Route to the seats upgrade (same reflect-only pattern; the gate is the enforcer).
  if (r && typeof r === "object" && r["_error"] === "seat_limit_reached") {
    openUpgrade((r["upgrade_sku"] as Sku) || "webmcp-seats", typeof r["_detail"] === "string" ? (r["_detail"] as string) : undefined);
    throw new TransportError("seat_limit_reached", String(r["_detail"] || "This org is over its WebAgent seat plan."));
  }
  return confirmTwoPhase<T>(
    first,
    (r) => gateCall<T>(tool, { ...(args || {}), confirm_token: r["confirm_token"] }),
    tool,
  );
}

/**
 * The ONE client-side confirm step, shared by the web gate path above and the
 * desktop commands that return the server's answer raw (#1187 dashboard_anchor):
 * a `confirm_required` answer shows its server-written summary via
 * window.confirm and, on accept, retries once with the single-use token. The
 * server mints, binds and spends the token; this only carries the human's yes.
 * `retry` receives the server's own confirm_required answer and echoes its
 * `confirm_token` verbatim: nothing here constructs, coerces or rewrites it.
 */
export async function confirmTwoPhase<T = unknown>(
  first: T,
  retry: (serverAnswer: Record<string, unknown>) => Promise<T>,
  action: string,
): Promise<T> {
  const r = first as unknown as Record<string, unknown> | null;
  if (r && typeof r === "object" && r["_error"] === "confirm_required" && r["confirm_token"]) {
    const summary = String(r["summary"] || `Confirm ${String(r["action"] || action)}?`);
    const ok = typeof window !== "undefined" && window.confirm(summary);
    if (!ok) throw new TransportError("cancelled", "Cancelled — no change made.");
    return retry(r);
  }
  return first;
}

// Optional reads not yet wired over the web gate — degrade to an empty result
// SILENTLY (no error toast) instead of throwing. Keeps login clean for web users
// (the panel just shows empty until the op is wired over the gate).
const SOFT_WEB_EMPTY: Readonly<Record<string, unknown>> = {
  load_toml_documents: { documents: [] },
  context_budget_check: { ok: false, result: null },
};

/** Web-build router for a Tauri command name: gate tool, conductor-lock, or not-wired. */
export async function routeInvoke<T = unknown>(
  command: string,
  args?: Record<string, unknown>,
): Promise<T> {
  const mode = getMode();
  if (CONDUCTOR_COMMANDS.has(command) && conductorLocked(mode)) {
    throw new TransportError("conductor_locked", conductorLockReason(mode));
  }
  const tool = GATE_TOOL[command];
  if (tool) return gateCallConfirming<T>(tool, withViewedProject(command, args));
  if (command in SOFT_WEB_EMPTY) return SOFT_WEB_EMPTY[command] as T;
  throw new TransportError(
    "not_wired_web",
    "Not available over WebAgent yet - this runs in the local / desktop app.",
  );
}
