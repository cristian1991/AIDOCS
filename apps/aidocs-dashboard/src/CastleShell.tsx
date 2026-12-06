/**
 * CastleShell — Phase 6b (2026-05-02).
 *
 * The new dashboard's outer chrome: left rail with grouped nav,
 * top strip with command palette + project/session selectors,
 * main pane (children), right context rail (children), bottom
 * status bar.
 *
 * Design language: Tailwind utilities + semantic castle palette
 * (allow=emerald, deny=red, warn=amber, info=cyan, flow=violet,
 * mute=slate). Dense layout, keyboard-first hooks, dark-only.
 *
 * Pages render inside <CastleShell>...</CastleShell> as children.
 * The shell is presentational — it doesn't own page state. App.tsx
 * still owns active-nav, project/session selection, snapshot data;
 * passes them in via props.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  BookOpen,
  Boxes,
  BrainCircuit,
  Command,
  FileCode2,
  GitFork,
  Gauge,
  KeyRound,
  Menu,
  MonitorDot,
  MoreHorizontal,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCcw,
  Search,
  ShieldCheck,
  TerminalSquare,
  UserCog,
  X,
} from "lucide-react";
import type { NavKey } from "./dashboardUtils";
import { RAIL, hashForRoute, railFor, routeFor, routesForRail, type RailItem } from "./routes";
import { cx } from "./ui/primitives";
import logoUrl from "./cn-logo.svg";
import { invoke } from "@tauri-apps/api/core";
import { WebmcpModePanel } from "./WebmcpModePanel";
import { isWebBuild, loadGateConnection } from "./webmcpScope";

// ── Nav counts ─────────────────────────────────────────────────────
//
// S2: the nav itself (sections, pages, labels) comes from the route registry
// (src/routes.ts). "rbac" is the read-only Users & Roles list; it carries the
// pending-escalation count as a badge and is never labelled "Approvals".

export type CastleNavCounts = {
  approvals?: number;
  incidents?: number;
  pending_escalations?: number;
};

// ── Top strip ───────────────────────────────────────────────────────

export type CastleTopStripProps = {
  projectLabel?: string;
  projectPath?: string;
  sessionLabel?: string;
  managedMode?: boolean;
  onCommandPalette?: () => void;
  onRefresh?: () => void;
  /** Replaces the read-only project pill when provided. */
  projectSelector?: React.ReactNode;
  /** Replaces the read-only session pill when provided. */
  sessionSelector?: React.ReactNode;
  /** Extra slot rendered between session and refresh — for
   * project-add / quick-action triggers. */
  extras?: React.ReactNode;
};

type TopStripInternalProps = CastleTopStripProps & {
  active: NavKey;
  drawerOpen: boolean;
  onMenu: () => void;
  menuButtonRef: React.RefObject<HTMLButtonElement>;
};

const ICON_BUTTON =
  "grid h-touch w-touch shrink-0 place-items-center rounded-box border border-castle-line bg-white/[0.035] text-castle-mute " +
  "hover:bg-white/[0.07] hover:text-slate-200 md:h-10 md:w-10 " +
  "focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-castle-allow";

function CastleTopStrip({
  projectLabel,
  projectPath,
  sessionLabel,
  onCommandPalette,
  onRefresh,
  projectSelector,
  sessionSelector,
  extras,
  active,
  drawerOpen,
  onMenu,
  menuButtonRef,
}: TopStripInternalProps) {
  const rail = railFor(active);
  const page = routeFor(active);
  return (
    // Phones: one 56px row. md+: wraps to a second row instead of pushing
    // controls off-screen when space runs out (narrow window, 200% text).
    <div className="flex h-14 shrink-0 items-center gap-2 border-b border-castle-line bg-castle-panel/85 px-pad-1 md:h-auto md:min-h-14 md:flex-wrap md:gap-3 md:px-pad-3 md:py-1">
      {/* Phones: the rail is a drawer behind this button. */}
      <button
        ref={menuButtonRef}
        type="button"
        onClick={onMenu}
        className={ICON_BUTTON + " md:hidden"}
        aria-label="Open navigation"
        aria-haspopup="dialog"
        aria-expanded={drawerOpen}
        aria-controls="castle-drawer"
      >
        <Menu className="h-5 w-5" aria-hidden="true" />
      </button>
      <div className="min-w-0 flex-1 md:hidden">
        <div className="truncate text-[10px] font-bold uppercase tracking-widest text-castle-allow">{rail.label}</div>
        <div className="truncate text-sm font-bold text-white">{page.label}</div>
      </div>
      <button
        type="button"
        onClick={onCommandPalette}
        className="hidden min-w-0 flex-1 items-center gap-3 rounded-box border border-castle-line bg-black/20 px-3 py-2 text-left transition hover:bg-black/30 md:flex md:basis-24"
        title="Open command palette (Ctrl-K)"
      >
        <Search className="h-4 w-4 text-castle-mute" aria-hidden="true" />
        <span className="truncate text-sm text-castle-mute">Command palette</span>
        <span className="ml-auto rounded-box border border-castle-line bg-white/[0.04] px-2 py-0.5 text-[11px] text-castle-mute">
          Ctrl K
        </span>
      </button>
      <button
        type="button"
        onClick={onCommandPalette}
        className={ICON_BUTTON + " md:hidden"}
        aria-label="Open command palette"
      >
        <Search className="h-4 w-4" aria-hidden="true" />
      </button>
      {projectSelector ? (
        <div className="hidden min-w-0 shrink md:block md:basis-[230px]">{projectSelector}</div>
      ) : (
        <div className="hidden min-w-0 max-w-[230px] shrink rounded-box border border-castle-line bg-black/20 px-pad-2 py-pad-1 md:block" title={projectPath}>
          <div className="text-[9px] font-bold uppercase tracking-widest text-castle-mute">Project</div>
          <div className="truncate text-sm text-slate-200">{projectLabel || projectPath || "—"}</div>
        </div>
      )}
      {sessionSelector ? (
        <div className="hidden min-w-0 shrink lg:block lg:basis-[230px]">{sessionSelector}</div>
      ) : (
        <div className="hidden min-w-0 max-w-[230px] shrink rounded-box border border-castle-line bg-black/20 px-pad-2 py-pad-1 lg:block">
          <div className="text-[9px] font-bold uppercase tracking-widest text-castle-mute">Session</div>
          <div className="truncate text-sm text-castle-allow">{sessionLabel || "—"}</div>
        </div>
      )}
      {extras && <div className="hidden shrink-0 items-center gap-2 md:flex">{extras}</div>}
      <WebmcpModePanel />
      <button
        type="button"
        onClick={onRefresh}
        className={ICON_BUTTON}
        title="Refresh snapshot (Ctrl-R)"
        aria-label="Refresh snapshot"
      >
        <RefreshCcw className="h-4 w-4" aria-hidden="true" />
      </button>
    </div>
  );
}

// ── Navigation (rail, drawer, sub-nav, bottom nav) ─────────────────
//
// Everything below renders from the route registry (src/routes.ts).

export type CastleNavProps = {
  active: NavKey;
  onSelect: (key: NavKey) => void;
  counts?: CastleNavCounts;
  managedMode?: boolean;
  version?: string;
};

function railBadge(item: RailItem, counts: CastleNavCounts): number | undefined {
  // The read-only Users & Roles page (under Settings) carries the pending
  // escalation count; the badge says "pending", never "approvals".
  return item.key === "settings" ? counts.pending_escalations : undefined;
}

function RailButton({
  item,
  active,
  collapsed,
  badge,
  touch,
  onSelect,
}: {
  item: RailItem;
  active: boolean;
  collapsed: boolean;
  badge?: number;
  touch?: boolean;
  onSelect: () => void;
}) {
  const { Icon } = item;
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-current={active ? "page" : undefined}
      aria-label={collapsed ? (badge ? `${item.label}, ${badge} pending` : item.label) : undefined}
      title={collapsed ? item.label : undefined}
      className={cx(
        "group relative flex w-full items-center gap-3 border-l-2 px-3 text-[12px] font-bold uppercase tracking-widish transition",
        touch ? "min-h-touch" : "min-h-row",
        collapsed && "justify-center px-0",
        "focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-castle-allow",
        active
          ? "border-castle-allow bg-castle-allow/10 text-white"
          : "border-transparent text-castle-mute hover:bg-white/[0.035] hover:text-slate-200",
      )}
    >
      <Icon
        aria-hidden="true"
        className={cx("h-4 w-4 shrink-0", active ? "text-castle-allow" : "text-castle-mute group-hover:text-slate-300")}
      />
      {collapsed ? null : <span className="truncate text-left">{item.label}</span>}
      {badge !== undefined && badge > 0 ? (
        <span
          className={cx(
            "rounded-box bg-castle-warn/20 px-1.5 py-0.5 font-mono text-[10px] font-bold text-castle-warn",
            collapsed ? "absolute right-1 top-1" : "ml-auto",
          )}
          aria-label={collapsed ? undefined : `${badge} pending`}
        >
          {badge}
        </span>
      ) : null}
    </button>
  );
}

function RailList({
  active,
  onSelect,
  counts,
  collapsed,
  touch,
}: {
  active: NavKey;
  onSelect: (key: NavKey) => void;
  counts: CastleNavCounts;
  collapsed: boolean;
  touch?: boolean;
}) {
  const current = railFor(active).key;
  const render = (item: RailItem) => (
    <li key={item.key}>
      <RailButton
        item={item}
        active={item.key === current}
        collapsed={collapsed}
        touch={touch}
        badge={railBadge(item, counts)}
        onSelect={() => onSelect(item.key === current ? active : item.home)}
      />
    </li>
  );
  return (
    <>
      <ul className="flex flex-col gap-0.5 py-2">{RAIL.filter((item) => !item.pinBottom).map(render)}</ul>
      <ul className="mt-auto flex flex-col gap-0.5 border-t border-castle-line py-2">
        {RAIL.filter((item) => item.pinBottom).map(render)}
      </ul>
    </>
  );
}

function BrandMark({ compact }: { compact?: boolean }) {
  return (
    <button
      type="button"
      onClick={() =>
        invoke("open_url", { url: "https://codenexus.cloud" }).catch(() =>
          window.open("https://codenexus.cloud", "_blank"),
        )
      }
      title="Open CodeNexus.cloud"
      aria-label="Open CodeNexus.cloud"
      className="flex min-w-0 items-center gap-3 text-left focus-visible:outline focus-visible:outline-2 focus-visible:outline-castle-allow"
    >
      <span className="relative grid h-8 w-8 shrink-0 place-items-center rounded-box border border-castle-allow/50 bg-castle-bg">
        <img src={logoUrl} alt="" className="h-5 w-5" />
      </span>
      {compact ? null : (
        <span className="min-w-0 leading-tight">
          <span className="block text-sm font-black tracking-tight text-white">AIDOCS</span>
          <span className="block text-[10px] uppercase tracking-widest text-castle-mute">Empire console</span>
        </span>
      )}
    </button>
  );
}

function CastleNavLeft({
  active,
  onSelect,
  counts = {},
  version,
  collapsed,
  onToggleCollapsed,
  railRef,
}: CastleNavProps & {
  collapsed: boolean;
  onToggleCollapsed: () => void;
  railRef?: React.RefObject<HTMLElement>;
}) {
  return (
    <aside
      ref={railRef}
      aria-label="Main navigation"
      className={cx(
        "hidden shrink-0 flex-col border-r border-castle-line bg-black/25 md:flex",
        collapsed ? "w-rail-collapsed" : "w-rail",
      )}
    >
      <div className={cx("flex h-14 items-center gap-2 border-b border-castle-line", collapsed ? "justify-center px-1" : "px-3")}>
        {collapsed ? null : <BrandMark />}
        <button
          type="button"
          onClick={onToggleCollapsed}
          aria-label={collapsed ? "Expand navigation" : "Collapse navigation"}
          aria-expanded={!collapsed}
          title={collapsed ? "Expand navigation" : "Collapse navigation"}
          className={cx(ICON_BUTTON, "md:h-8 md:w-8", collapsed ? "" : "ml-auto")}
        >
          {collapsed ? <PanelLeftOpen className="h-4 w-4" aria-hidden="true" /> : <PanelLeftClose className="h-4 w-4" aria-hidden="true" />}
        </button>
      </div>
      <nav aria-label="Sections" className="flex min-h-0 flex-1 flex-col overflow-y-auto">
        <RailList active={active} onSelect={onSelect} counts={counts} collapsed={collapsed} />
      </nav>
      {version && !collapsed ? (
        <div className="border-t border-castle-line px-3 py-2">
          <div className="text-[9px] font-bold uppercase tracking-widest text-castle-mute">Version</div>
          <div className="mt-0.5 truncate font-mono text-[11px] text-slate-300" title={version}>{version}</div>
        </div>
      ) : null}
    </aside>
  );
}

/**
 * True when a focus target is actually rendered: not inside [hidden], no
 * display:none / visibility:hidden on it or an ancestor, and (where the
 * engine does layout) it has client rects. jsdom has no layout, so the rect
 * check only applies when the document itself has rects.
 */
function isRendered(node: HTMLElement): boolean {
  if (node.closest("[hidden]")) return false;
  for (let el: HTMLElement | null = node; el; el = el.parentElement) {
    const cs = window.getComputedStyle(el);
    if (cs.display === "none") return false;
    if (el === node && cs.visibility === "hidden") return false;
  }
  const hasLayout = document.documentElement.getClientRects().length > 0;
  return !hasLayout || node.getClientRects().length > 0;
}

/** Matches the Tailwind `md` breakpoint the drawer / rail switch on. */
const DESKTOP_QUERY = "(min-width: 768px)";

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Phone navigation drawer: a real modal dialog. Focus moves in on open, Tab
 * cycles inside it, Escape / backdrop / a pick closes it, and focus returns
 * to the control that opened it.
 */
function CastleDrawer({
  open,
  onClose,
  active,
  onSelect,
  counts,
  version,
  projectSelector,
  sessionSelector,
  extras,
  connection,
}: {
  open: boolean;
  onClose: () => void;
  active: NavKey;
  onSelect: (key: NavKey) => void;
  counts: CastleNavCounts;
  version?: string;
  projectSelector?: React.ReactNode;
  sessionSelector?: React.ReactNode;
  extras?: React.ReactNode;
  connection: { connected: boolean; label: string };
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    closeRef.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab" || !panelRef.current) return;
      const nodes = Array.from(panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(isRendered);
      if (nodes.length === 0) return;
      const first = nodes[0];
      const last = nodes[nodes.length - 1];
      const inside = panelRef.current.contains(document.activeElement);
      if (event.shiftKey && (document.activeElement === first || !inside)) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (document.activeElement === last || !inside)) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 md:hidden">
      <div className="absolute inset-0 bg-black/60" onClick={onClose} aria-hidden="true" data-testid="drawer-backdrop" />
      <div
        ref={panelRef}
        id="castle-drawer"
        role="dialog"
        aria-modal="true"
        aria-label="Navigation"
        className="absolute inset-y-0 left-0 flex w-[min(85vw,300px)] flex-col overflow-y-auto border-r border-castle-line bg-castle-panel pb-[env(safe-area-inset-bottom)]"
      >
        <div className="flex h-14 shrink-0 items-center gap-2 border-b border-castle-line px-3">
          <BrandMark />
          <button
            ref={closeRef}
            type="button"
            onClick={onClose}
            aria-label="Close navigation"
            className={cx(ICON_BUTTON, "ml-auto")}
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>
        <nav aria-label="Sections" className="flex flex-col">
          <RailList
            active={active}
            onSelect={(key) => {
              onSelect(key);
              onClose();
            }}
            counts={counts}
            collapsed={false}
            touch
          />
        </nav>
        {projectSelector || sessionSelector ? (
          <div className="flex flex-col gap-2 border-t border-castle-line p-3">
            {projectSelector}
            {sessionSelector}
          </div>
        ) : null}
        {extras ? <div className="flex flex-wrap items-center gap-2 border-t border-castle-line p-3">{extras}</div> : null}
        <div className="mt-auto border-t border-castle-line px-3 py-2 text-[11px]">
          <span className={cx("flex items-center gap-1", connection.connected ? "text-castle-allow" : "text-castle-deny")}>
            <span aria-hidden="true" className={cx("h-1.5 w-1.5 rounded-full", connection.connected ? "bg-castle-allow" : "bg-castle-deny")} />
            {connection.label}
          </span>
          {version ? <div className="mt-1 truncate font-mono text-castle-mute">{version}</div> : null}
        </div>
      </div>
    </div>
  );
}

/** Pages of the current section (e.g. Activity: Events · Event Stats · Usage). */
function CastleSubNav({
  active,
  onSelect,
  counts,
}: {
  active: NavKey;
  onSelect: (key: NavKey) => void;
  counts: CastleNavCounts;
}) {
  const rail = railFor(active);
  const pages = routesForRail(rail.key);
  if (pages.length < 2) return null;
  return (
    <nav
      aria-label={`${rail.label} pages`}
      className="flex min-w-0 max-w-full shrink-0 gap-1 overflow-x-auto border-b border-castle-line bg-black/10 px-pad-1 md:px-pad-3"
    >
      {pages.map((route) => {
        const current = route.key === active;
        const badge = route.key === "rbac" ? counts.pending_escalations : undefined;
        return (
          <button
            key={route.key}
            type="button"
            onClick={() => onSelect(route.key)}
            aria-current={current ? "page" : undefined}
            className={cx(
              "inline-flex min-h-touch shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 px-3 text-[11px] font-bold uppercase tracking-widest md:min-h-row",
              "focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-castle-allow",
              current ? "border-castle-allow text-castle-allow" : "border-transparent text-castle-mute hover:text-slate-200",
            )}
          >
            {route.label}
            {badge ? <span className="font-mono text-[10px] text-castle-warn" aria-label={`${badge} pending`}>{badge}</span> : null}
          </button>
        );
      })}
    </nav>
  );
}

/** Phone bottom nav: the 3 most used sections + More (opens the drawer). */
function CastleBottomNav({
  active,
  onSelect,
  onMore,
  moreOpen,
  moreButtonRef,
}: {
  active: NavKey;
  onSelect: (key: NavKey) => void;
  onMore: () => void;
  moreOpen: boolean;
  moreButtonRef: React.RefObject<HTMLButtonElement>;
}) {
  const current = railFor(active).key;
  const tabs = RAIL.filter((item) => item.mobileTab);
  const moreActive = !tabs.some((item) => item.key === current);
  const cell =
    "flex min-h-touch min-w-0 flex-1 flex-col items-center justify-center gap-0.5 border-t-2 text-[10px] font-bold uppercase tracking-widish " +
    "focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-castle-allow";
  return (
    <nav
      aria-label="Primary"
      className="flex shrink-0 border-t border-castle-line bg-castle-panel pb-[env(safe-area-inset-bottom)] md:hidden"
    >
      {tabs.map((item) => {
        const isActive = item.key === current;
        const { Icon } = item;
        return (
          <button
            key={item.key}
            type="button"
            onClick={() => onSelect(item.key === current ? active : item.home)}
            aria-current={isActive ? "page" : undefined}
            className={cx(cell, isActive ? "border-castle-allow text-castle-allow" : "border-transparent text-castle-mute")}
          >
            <Icon className="h-5 w-5" aria-hidden="true" />
            <span className="truncate">{item.label}</span>
          </button>
        );
      })}
      <button
        ref={moreButtonRef}
        type="button"
        onClick={onMore}
        aria-haspopup="dialog"
        aria-expanded={moreOpen}
        aria-controls="castle-drawer"
        className={cx(cell, moreActive ? "border-castle-allow text-castle-allow" : "border-transparent text-castle-mute")}
      >
        <MoreHorizontal className="h-5 w-5" aria-hidden="true" />
        <span className="truncate">{moreActive ? railFor(active).label : "More"}</span>
      </button>
    </nav>
  );
}

function connectionState(mcpConnected: boolean): { connected: boolean; label: string } {
  // In the web build the dashboard's live link is the WebAgent GATE (a valid bearer
  // session), not a local managed conductor, so report THAT truthfully instead of
  // a misleading red "MCP disconnected". (mcpConnected = local managed mode.)
  const web = isWebBuild();
  const connected = web ? !!loadGateConnection() : mcpConnected;
  const label = web
    ? (connected ? "WebAgent gate" : "WebAgent gate offline")
    : (connected ? "MCP connected" : "MCP disconnected");
  return { connected, label };
}

const RAIL_COLLAPSED_KEY = "aidocs.dashboard.railCollapsed";

function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem(RAIL_COLLAPSED_KEY) === "1";
  } catch {
    return false;
  }
}

function writeCollapsed(value: boolean): void {
  try {
    window.localStorage.setItem(RAIL_COLLAPSED_KEY, value ? "1" : "0");
  } catch {
    /* per-viewer convenience only; ignore blocked storage */
  }
}

// ── Status bar ──────────────────────────────────────────────────────

export type CastleStatusBarProps = {
  mcpConnected: boolean;
  projectName?: string;
  sessionId?: string;
  activeLayer?: string;
  saveState?: string;
};

function CastleStatusBar({
  mcpConnected,
  projectName,
  sessionId,
  activeLayer,
  saveState,
}: CastleStatusBarProps) {
  const { connected, label: connLabel } = connectionState(mcpConnected);
  return (
    // Desktop only; on phones the drawer footer carries the connection state.
    <div className="hidden h-7 shrink-0 items-center gap-3 border-t border-castle-line bg-black/35 px-3 text-[11px] text-castle-mute md:flex">
      <span
        className={
          "flex items-center gap-1 " +
          (connected ? "text-castle-allow" : "text-castle-deny")
        }
        title={connLabel}
      >
        <span
          className={
            "h-1.5 w-1.5 rounded-full " +
            (connected ? "bg-castle-allow" : "bg-castle-deny")
          }
        />
        {connLabel}
      </span>
      {projectName && <span>{projectName}</span>}
      {sessionId && <span className="truncate">{sessionId}</span>}
      {activeLayer && (
        <span className="text-castle-flow">active layer: {activeLayer}</span>
      )}
      <span className="ml-auto">{saveState ?? "—"}</span>
      <span>Ctrl-K command center</span>
    </div>
  );
}

// ── Right context rail ──────────────────────────────────────────────

export type CastleContextRailProps = {
  title?: string;
  children: React.ReactNode;
  open?: boolean;
};

function CastleContextRail({
  title = "Context",
  children,
  open = true,
}: CastleContextRailProps) {
  if (!open) return null;
  return (
    <aside className="hidden w-[340px] shrink-0 flex-col border-l border-castle-line bg-castle-panel/85 xl:flex">
      <div className="flex items-center gap-2 border-b border-castle-line px-4 py-3">
        <BookOpen className="h-3.5 w-3.5 text-castle-info" />
        <div className="text-[10px] font-black uppercase tracking-widest text-castle-mute">
          {title}
        </div>
      </div>
      <div className="flex-1 overflow-y-auto p-4">{children}</div>
    </aside>
  );
}

// ── Page header ─────────────────────────────────────────────────────

export type CastlePageHeaderProps = {
  eyebrow?: string;
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
};

export function CastlePageHeader({
  eyebrow,
  title,
  subtitle,
  actions,
}: CastlePageHeaderProps) {
  return (
    <div className="flex shrink-0 flex-nowrap items-center justify-between gap-3 border-b border-castle-line px-pad-3 py-pad-2">
      <div className="min-w-0">
        {eyebrow && (
          <div className="text-[10px] font-black uppercase tracking-widest text-castle-allow">
            {eyebrow}
          </div>
        )}
        <h1 className="mt-1 truncate text-2xl font-black tracking-tight text-white">
          {title}
        </h1>
        {subtitle && (
          <div className="mt-1 truncate text-sm text-castle-mute">{subtitle}</div>
        )}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

// ── Shell wrapper ───────────────────────────────────────────────────

export type CastleShellProps = {
  active: NavKey;
  onSelect: (key: NavKey) => void;
  counts?: CastleNavCounts;
  managedMode?: boolean;
  version?: string;
  // Top strip
  projectLabel?: string;
  projectPath?: string;
  sessionLabel?: string;
  onCommandPalette?: () => void;
  onRefresh?: () => void;
  projectSelector?: React.ReactNode;
  sessionSelector?: React.ReactNode;
  topStripExtras?: React.ReactNode;
  // Status bar
  mcpConnected: boolean;
  activeLayer?: string;
  saveState?: string;
  // Context rail
  contextTitle?: string;
  contextOpen?: boolean;
  contextRail?: React.ReactNode;
  // Main content
  children: React.ReactNode;
};

export function CastleShell({
  active,
  onSelect,
  counts,
  managedMode,
  version,
  projectLabel,
  projectPath,
  sessionLabel,
  onCommandPalette,
  onRefresh,
  projectSelector,
  sessionSelector,
  topStripExtras,
  mcpConnected,
  activeLayer,
  saveState,
  contextTitle,
  contextOpen = true,
  contextRail,
  children,
}: CastleShellProps) {
  // Keyboard hooks: cmd-k / Ctrl-K → command palette; cmd-r / Ctrl-R
  // → refresh. Lives at the shell so every page benefits.
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      const ctrlOrCmd = e.ctrlKey || e.metaKey;
      if (ctrlOrCmd && (e.key === "k" || e.key === "K")) {
        e.preventDefault();
        onCommandPalette?.();
      } else if (ctrlOrCmd && (e.key === "r" || e.key === "R")) {
        e.preventDefault();
        onRefresh?.();
      } else if (e.key === "/") {
        // Don't intercept / when an input has focus.
        const target = e.target as HTMLElement | null;
        if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)) {
          return;
        }
        e.preventDefault();
        onCommandPalette?.();
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [onCommandPalette, onRefresh]);

  // Deep links: keep the canonical `#/<path>` of the open page in the URL
  // (replaceState: no history spam, no hashchange loop). Only the mounted
  // shell writes it, so the login wall's URL is never touched.
  useEffect(() => {
    if (typeof window === "undefined") return;
    const want = hashForRoute(active);
    if (window.location.hash !== want) window.history.replaceState(null, "", want);
  }, [active]);

  // Phone drawer (below md) + collapsible rail (md and up).
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [collapsed, setCollapsed] = useState<boolean>(() => readCollapsed());
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const moreButtonRef = useRef<HTMLButtonElement>(null);
  const openerRef = useRef<HTMLButtonElement | null>(null);
  const openDrawer = (opener: HTMLButtonElement | null) => {
    openerRef.current = opener;
    setDrawerOpen(true);
  };
  const closeDrawer = useCallback(() => {
    setDrawerOpen(false);
    // Return focus to whatever opened the drawer (menu button or More).
    const opener = openerRef.current;
    window.setTimeout(() => opener?.focus(), 0);
  }, []);
  // Crossing into md+ with the drawer open (rotate, resize, split screen):
  // the drawer is CSS-hidden there, so close it for real - otherwise main
  // stays aria-hidden and the focus trap holds hidden nodes. Focus lands on
  // the visible rail's current section.
  const railRef = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!drawerOpen || typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia(DESKTOP_QUERY);
    const onChange = () => {
      if (!mq.matches) return;
      setDrawerOpen(false);
      window.setTimeout(() => {
        const rail = railRef.current;
        const target =
          rail?.querySelector<HTMLElement>('[aria-current="page"]') ?? rail?.querySelector<HTMLElement>("button");
        target?.focus();
      }, 0);
    };
    onChange();
    if (typeof mq.addEventListener === "function") {
      mq.addEventListener("change", onChange);
      return () => mq.removeEventListener("change", onChange);
    }
    mq.addListener(onChange);
    return () => mq.removeListener(onChange);
  }, [drawerOpen]);
  const toggleCollapsed = () => {
    setCollapsed((value) => {
      writeCollapsed(!value);
      return !value;
    });
  };
  const navCounts = counts ?? {};
  const connection = connectionState(mcpConnected);

  return (
    <div className="flex h-dvh flex-col bg-castle-bg text-slate-200">
      <div className="flex min-h-0 flex-1 overflow-hidden" aria-hidden={drawerOpen || undefined}>
        <CastleNavLeft
          active={active}
          onSelect={onSelect}
          counts={navCounts}
          managedMode={managedMode}
          version={version}
          collapsed={collapsed}
          onToggleCollapsed={toggleCollapsed}
          railRef={railRef}
        />
        <main className="flex min-w-0 flex-1 flex-col">
          <CastleTopStrip
            projectLabel={projectLabel}
            projectPath={projectPath}
            sessionLabel={sessionLabel}
            managedMode={managedMode}
            onCommandPalette={onCommandPalette}
            onRefresh={onRefresh}
            projectSelector={projectSelector}
            sessionSelector={sessionSelector}
            extras={topStripExtras}
            active={active}
            drawerOpen={drawerOpen}
            onMenu={() => openDrawer(menuButtonRef.current)}
            menuButtonRef={menuButtonRef}
          />
          <CastleSubNav active={active} onSelect={onSelect} counts={navCounts} />
          <div className="flex min-h-0 min-w-0 flex-1">
            <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-y-auto">{children}</div>
            {contextRail && (
              <CastleContextRail title={contextTitle} open={contextOpen}>
                {contextRail}
              </CastleContextRail>
            )}
          </div>
        </main>
      </div>
      <CastleBottomNav
        active={active}
        onSelect={onSelect}
        onMore={() => openDrawer(moreButtonRef.current)}
        moreOpen={drawerOpen}
        moreButtonRef={moreButtonRef}
      />
      <CastleStatusBar
        mcpConnected={mcpConnected}
        projectName={projectLabel}
        sessionId={sessionLabel}
        activeLayer={activeLayer}
        saveState={saveState}
      />
      <CastleDrawer
        open={drawerOpen}
        onClose={closeDrawer}
        active={active}
        onSelect={onSelect}
        counts={navCounts}
        version={version}
        projectSelector={projectSelector}
        sessionSelector={sessionSelector}
        extras={topStripExtras}
        connection={connection}
      />
    </div>
  );
}

// ── Tiny shared primitives — pages reuse these ─────────────────────

export function CastlePill({
  children,
  tone = "default",
  className = "",
}: {
  children: React.ReactNode;
  tone?: "default" | "ok" | "warn" | "danger" | "info" | "flow" | "muted";
  className?: string;
}) {
  const toneClass =
    {
      default: "border-castle-line bg-white/[0.045] text-slate-300",
      ok: "border-castle-allow/35 bg-castle-allow/10 text-castle-allow",
      warn: "border-castle-warn/35 bg-castle-warn/10 text-castle-warn",
      danger: "border-castle-deny/35 bg-castle-deny/10 text-castle-deny",
      info: "border-castle-info/35 bg-castle-info/10 text-castle-info",
      flow: "border-castle-flow/35 bg-castle-flow/10 text-castle-flow",
      muted: "border-castle-line bg-black/30 text-castle-mute",
    }[tone];
  return (
    <span
      className={
        "inline-block rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-widest " +
        toneClass +
        " " +
        className
      }
    >
      {children}
    </span>
  );
}

export function CastleButton({
  children,
  onClick,
  tone = "default",
  disabled,
  title,
  className = "",
  type = "button",
}: {
  children: React.ReactNode;
  onClick?: () => void;
  tone?: "default" | "primary" | "danger" | "warn";
  disabled?: boolean;
  title?: string;
  className?: string;
  type?: "button" | "submit";
}) {
  const toneClass =
    {
      default:
        "border-castle-line bg-white/[0.035] text-slate-300 hover:bg-white/[0.07]",
      primary:
        "border-castle-allow/35 bg-castle-allow/15 text-castle-allow hover:bg-castle-allow/25",
      danger:
        "border-castle-deny/35 bg-castle-deny/15 text-castle-deny hover:bg-castle-deny/25",
      warn:
        "border-castle-warn/35 bg-castle-warn/15 text-castle-warn hover:bg-castle-warn/25",
    }[tone];
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      title={title}
      className={
        "rounded-xl border px-3 py-2 text-sm font-bold transition disabled:cursor-not-allowed disabled:opacity-50 " +
        toneClass +
        " " +
        className
      }
    >
      {children}
    </button>
  );
}

// Re-export icons commonly used by pages so callers don't need to
// know lucide-react's name catalog.
export {
  Activity,
  AlertTriangle,
  Archive,
  BookOpen,
  Boxes,
  BrainCircuit,
  Command,
  FileCode2,
  Gauge,
  KeyRound,
  MonitorDot,
  Network,
  RefreshCcw,
  Search,
  ShieldCheck,
  TerminalSquare,
  UserCog,
};

// Suppress unused-warning: `useState` may be needed by future shell
// extensions (sidebar collapsed state, theme toggle).
void useState;
