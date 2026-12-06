/**
 * Route registry (dashboard S2) — the ONE table that drives navigation in
 * both shells (Tauri exe and web bundle compile the same file):
 *
 *   - the left rail and the phone drawer          (RAIL)
 *   - the per-section sub-nav tabs                (routesForRail)
 *   - the phone bottom nav                        (RAIL[].mobileTab)
 *   - the command palette "Open …" commands       (ROUTES)
 *   - deep links + legacy redirects               (routeFromHash / hashForRoute)
 *
 * Every NavKey keeps its page in S2; pages are only GROUPED under 7 rail
 * items. Inbox joins in S4 when it has real content (no placeholder).
 *
 * Labels say what the page shows (LIVE-NUMBERS 2026-11-15, Kestrel R0B):
 * the read-only roles list is "Users & Roles", never "Approvals"; the
 * event/token totals page is "Event Stats", never "Incidents".
 */
import type { ComponentType } from "react";
import {
  Activity,
  Archive,
  Boxes,
  BrainCircuit,
  Command,
  FileCode2,
  Gauge,
  GitFork,
  KeyRound,
  ListTodo,
  MessagesSquare,
  MonitorDot,
  Network,
  RefreshCcw,
  Settings,
  ShieldCheck,
  TerminalSquare,
} from "lucide-react";
import type { NavKey } from "./dashboardUtils";

export type RailKey = "now" | "messages" | "activity" | "agents" | "work" | "memory" | "settings";

export type IconType = ComponentType<{ className?: string; "aria-hidden"?: boolean | "true" | "false" }>;

export type RailItem = {
  key: RailKey;
  label: string;
  Icon: IconType;
  /** The page a click on the rail item opens. */
  home: NavKey;
  /** Shown in the phone bottom nav (the rest live behind "More"). */
  mobileTab?: boolean;
  /** Pinned to the bottom of the rail. */
  pinBottom?: boolean;
};

export type RouteDef = {
  key: NavKey;
  label: string;
  rail: RailKey;
  /** Canonical deep-link path: `#/<path>`. */
  path: string;
  /** Old spellings that redirect here (legacy hashes, old NavKeys). */
  aliases?: string[];
  Icon: IconType;
};

export const RAIL: RailItem[] = [
  { key: "now", label: "Now", Icon: Gauge, home: "overview", mobileTab: true },
  { key: "messages", label: "Messages", Icon: MessagesSquare, home: "messages", mobileTab: true },
  { key: "activity", label: "Activity", Icon: MonitorDot, home: "execution", mobileTab: true },
  { key: "agents", label: "Agents", Icon: Archive, home: "sessions" },
  { key: "work", label: "Work", Icon: ListTodo, home: "backlog" },
  { key: "memory", label: "Memory", Icon: GitFork, home: "memory" },
  { key: "settings", label: "Settings", Icon: Settings, home: "settings", pinBottom: true },
];

export const ROUTES: RouteDef[] = [
  { key: "overview", label: "Live", rail: "now", path: "now", aliases: ["overview", "live"], Icon: Gauge },
  { key: "messages", label: "Messages", rail: "messages", path: "messages", Icon: MessagesSquare },
  { key: "execution", label: "Events", rail: "activity", path: "activity/events", aliases: ["activity", "execution", "events"], Icon: MonitorDot },
  { key: "monitoring", label: "Event Stats", rail: "activity", path: "activity/stats", aliases: ["monitoring"], Icon: Activity },
  { key: "usage", label: "Usage", rail: "activity", path: "activity/usage", aliases: ["usage"], Icon: Activity },
  { key: "sessions", label: "Sessions", rail: "agents", path: "agents/sessions", aliases: ["agents", "sessions"], Icon: Archive },
  { key: "conductor", label: "Conductor", rail: "agents", path: "agents/conductor", aliases: ["conductor"], Icon: Command },
  { key: "backlog", label: "Backlog", rail: "work", path: "work", aliases: ["backlog", "backlog-todo"], Icon: ListTodo },
  { key: "memory", label: "Memory Graph", rail: "memory", path: "memory/graph", aliases: ["memory"], Icon: GitFork },
  { key: "code_graph", label: "Code Graph", rail: "memory", path: "memory/code", aliases: ["code_graph", "code-graph", "code"], Icon: FileCode2 },
  { key: "ref_integrity", label: "Ref Integrity", rail: "memory", path: "memory/refs", aliases: ["ref-integrity", "ref_integrity"], Icon: ShieldCheck },
  { key: "settings", label: "Settings", rail: "settings", path: "settings/general", aliases: ["settings"], Icon: Settings },
  { key: "shell_policy", label: "Shell Policy", rail: "settings", path: "settings/shell", aliases: ["shell_policy", "shell-policy"], Icon: TerminalSquare },
  { key: "conductor_agents", label: "Agent Models", rail: "settings", path: "settings/agents", aliases: ["conductor_agents"], Icon: Network },
  { key: "skills", label: "Skills", rail: "settings", path: "settings/skills", aliases: ["skills"], Icon: BrainCircuit },
  { key: "registry", label: "MCP", rail: "settings", path: "settings/mcp", aliases: ["registry", "mcp"], Icon: Boxes },
  { key: "rbac", label: "Users & Roles", rail: "settings", path: "settings/access", aliases: ["rbac"], Icon: KeyRound },
  { key: "config_toml", label: "TOML Configs", rail: "settings", path: "settings/toml", aliases: ["config_toml"], Icon: FileCode2 },
  { key: "updates", label: "Updates", rail: "settings", path: "settings/updates", aliases: ["updates"], Icon: RefreshCcw },
];

const BY_KEY = new Map<NavKey, RouteDef>(ROUTES.map((route) => [route.key, route]));

export function routeFor(key: NavKey): RouteDef {
  const route = BY_KEY.get(key);
  if (!route) throw new Error(`no route registered for nav key "${key}"`);
  return route;
}

export function railFor(key: NavKey): RailItem {
  const rail = routeFor(key).rail;
  return RAIL.find((item) => item.key === rail) as RailItem;
}

export function routesForRail(rail: RailKey): RouteDef[] {
  return ROUTES.filter((route) => route.rail === rail);
}

/** `#/activity/events` for a NavKey. */
export function hashForRoute(key: NavKey): string {
  return `#/${routeFor(key).path}`;
}

/**
 * Resolve a location hash to a NavKey: canonical paths (`#/settings/shell`),
 * legacy hashes (`#backlog-todo`, `#ref-integrity`) and old NavKey spellings
 * (`#/shell_policy`). Unknown or empty -> null (the caller keeps its page).
 */
export function routeFromHash(hash: string | null | undefined): NavKey | null {
  let decoded: string;
  try {
    decoded = decodeURIComponent(String(hash ?? ""));
  } catch {
    // Malformed percent-encoding (`#/%`, `#/%ZZ`, truncated UTF-8) is an
    // unknown link, never an exception: this runs in App's first render.
    return null;
  }
  const raw = decoded
    .replace(/^#/, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "")
    .toLowerCase();
  if (!raw) return null;
  for (const route of ROUTES) {
    if (route.path === raw) return route.key;
  }
  for (const route of ROUTES) {
    if (route.aliases?.includes(raw)) return route.key;
  }
  return null;
}

/** First render: the page a deep link names, else Now (malformed included). */
export function initialRoute(hash: string | null | undefined): NavKey {
  return routeFromHash(hash) ?? "overview";
}

/**
 * A hashchange: a known link selects its page; an emptied hash (e.g.
 * RefIntegrity's close) returns to Now; anything else, malformed included,
 * keeps the current page (null). Shared by App and the e2e harness.
 */
export function routeForHashChange(hash: string | null | undefined): NavKey | null {
  const key = routeFromHash(hash);
  if (key) return key;
  const raw = String(hash ?? "");
  return raw === "" || raw === "#" ? "overview" : null;
}
