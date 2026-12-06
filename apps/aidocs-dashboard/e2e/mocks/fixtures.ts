// MOCK-ONLY fixtures for the S2 Playwright harness. Nothing here talks to a
// gate, a Tauri runtime or a login: the harness aliases the transports to
// e2e/mocks/* and every answer comes from this file.
import type { BashPolicySnapshot, DashboardSnapshot } from "../../src/dashboardApi";

const now = Date.now();
// The gate's message timestamps are epoch SECONDS.
const nowS = Math.floor(now / 1000);
const iso = (minutesAgo: number) => new Date(now - minutesAgo * 60_000).toISOString();

export const liveSnapshot = {
  plans: [
    {
      session_id: "s1",
      title: "Dashboard S2 rollout",
      status: "active",
      conductor: {
        graph: {
          lanes: [
            { lane_id: "tokens", name: "Design tokens" },
            { lane_id: "shell", name: "Responsive shell" },
            { lane_id: "pages", name: "Page migration" },
          ],
        },
        runnable: { runnable_lane_ids: ["shell"], blocked_reasons: { pages: ["waiting on shell"] } },
      },
    },
  ],
  execution: {
    summary: {
      total_events: 48210,
      by_action_kind: {},
      by_event_kind: { bash_policy_block: 3 },
      by_source: {},
      window: { total: 1284, tool_calls: 412, blocked: 3, failed: 1, strikes: 0, quiet: 820, seconds: 3600 },
    },
    recent: [],
    recent_signal: [
      { event_id: "e1", observed_at: iso(1), event_kind: "tool_call", action_kind: "read", capability_name: "ai_get_lines", status: "ok", display_class: "signal", payload: { lane_id: "shell" } },
      { event_id: "e2", observed_at: iso(2), event_kind: "bash_policy_block", action_kind: null, capability_name: null, status: "blocked", display_class: "blocked", payload: { lane_id: "pages" } },
      { event_id: "e3", observed_at: iso(3), event_kind: "tool_call", action_kind: "edit", capability_name: "ai_replace_with_a_really_long_capability_name_for_wrapping", status: "ok", display_class: "signal", payload: { lane_id: "tokens" } },
      { event_id: "e4", observed_at: iso(5), event_kind: "tool_call", action_kind: "test", capability_name: "vitest", status: "failed", display_class: "signal", payload: {} },
    ],
  },
  config: {
    rbac: {
      pending_escalations: [
        { request_id: "esc-1", gate_permission: "bash.allow.psql", requester_label: "worker-lane-pages" },
      ],
      summary: { pending_escalation_count: 1 },
    },
  },
  token_usage: { token_estimates: { tokens_in: 182000, tokens_out: 41000, total: 223000 } },
} as unknown as DashboardSnapshot;
// recent mirrors the signal feed (the "show mechanical" view).
(liveSnapshot as unknown as { execution: { recent: unknown[]; recent_signal: unknown[] } }).execution.recent =
  (liveSnapshot as unknown as { execution: { recent_signal: unknown[] } }).execution.recent_signal;

const cmd = (factory: string, global: string, project: string, session: string, effective: string, patterns = ["*"]) => ({
  factory, global, project, session, effective, patterns,
});

export const bashPolicy = {
  default: "block",
  layers: ["factory", "global", "project", "session"],
  commands: {
    git: cmd("allow", "bubble", "bubble", "bubble", "allow"),
    npm: cmd("allow", "bubble", "allow", "bubble", "allow"),
    rm: cmd("deny", "bubble", "bubble", "bubble", "deny"),
    psql: cmd("bubble", "bubble", "allow", "bubble", "allow"),
    curl: cmd("bubble", "deny", "bubble", "bubble", "deny"),
    sed: cmd("allow", "bubble", "bubble", "bubble", "allow", ["-n", "--version"]),
    "a-very-long-command-name-that-must-wrap": cmd("bubble", "bubble", "bubble", "bubble", "bubble"),
  },
} as unknown as BashPolicySnapshot;

export const operatorThreads = {
  ok: true,
  threads: [
    {
      id: "m1", created_at: nowS - 120, sender: "operator", subject: "Ship S2 to the phone build?",
      state: { read: false }, counterpart_actor_id: "conductor:7f3a9c1e2b4d", counterpart_rank: "consul",
      counterpart_nickname: "Kestrel", thread_id: "t1", unread: true,
    },
    {
      id: "m2", created_at: nowS - 3600, sender: "agent", subject: "Lane pages blocked on shell",
      state: { read: true, response: "ok" }, counterpart_actor_id: "worker:lane-pages-0123456789abcdef",
      counterpart_nickname: "", thread_id: "t2", unread: false,
    },
  ],
  has_more: false,
};

export const operatorThread = {
  ok: true,
  thread_id: "t1",
  messages: [
    {
      id: "m1", subject: "Ship S2 to the phone build?", body: "Responsive shell, drawer and bottom nav are in. Screenshots at 375/390/1280 attached in the report.",
      response: "", status: "delivered", origin: "operator",
      sender_actor_id: "operator:dashboard-0000000000000000", target_actor_id: "conductor:7f3a9c1e2b4d",
      created_at: nowS - 120,
    },
  ],
};

export const operatorRoster = {
  ok: true,
  actors: [
    { actor_id: "conductor:7f3a9c1e2b4d", actor_kind: "conductor", nickname: "Kestrel", rank: "consul", addressable: true, operator_sendable: true, operator_refusal: "" },
    { actor_id: "worker:lane-pages-0123456789abcdef", actor_kind: "worker", addressable: false, operator_sendable: true, operator_refusal: "" },
  ],
};

export const gateTools: Record<string, unknown> = {
  dashboard_operator_threads: operatorThreads,
  dashboard_operator_thread: operatorThread,
  dashboard_agent_roster: operatorRoster,
  dashboard_operator_mark_read: { ok: true },
  dashboard_operator_send: { ok: true, message_id: "m3", target_actor_id: "conductor:7f3a9c1e2b4d" },
};
