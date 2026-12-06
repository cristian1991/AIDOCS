/**
 * Small shared UI bits for the two graph pages (dashboard-graphs): the
 * Graph / List switch and the CSS-only default that shows the LIST on phones
 * and the GRAPH from md up (no matchMedia, per the S2 primitives rule).
 */
import { cx } from "./ui/primitives";

export type ViewMode = "auto" | "graph" | "list";

/** Classes for the graph pane and the list pane under a view mode. */
export function viewClasses(mode: ViewMode): { graph: string; list: string } {
  if (mode === "graph") return { graph: "block", list: "hidden" };
  if (mode === "list") return { graph: "hidden", list: "block" };
  return { graph: "hidden md:block", list: "block md:hidden" };
}

export function ViewToggle({ mode, onChange }: { mode: ViewMode; onChange: (mode: ViewMode) => void }) {
  const btn = (key: "graph" | "list", label: string, autoActive: string) => (
    <button
      type="button"
      onClick={() => onChange(key)}
      aria-pressed={mode === "auto" ? undefined : mode === key}
      className={cx(
        "inline-flex min-h-touch items-center px-3 text-[11px] font-bold uppercase tracking-widest md:min-h-row",
        "focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-castle-allow",
        mode === key ? "bg-castle-allow/15 text-castle-allow" : mode === "auto" ? autoActive : "text-castle-mute hover:text-slate-200",
      )}
    >
      {label}
    </button>
  );
  return (
    <div role="group" aria-label="View" className="inline-flex overflow-hidden rounded-box border border-castle-line">
      {btn("graph", "Graph", "text-castle-mute md:bg-castle-allow/15 md:text-castle-allow")}
      {btn("list", "List", "bg-castle-allow/15 text-castle-allow md:bg-transparent md:text-castle-mute")}
    </div>
  );
}

/** A colour swatch + label + count, togglable (the kind legend). */
export function LegendChip({
  label,
  color,
  count,
  active,
  onClick,
}: {
  label: string;
  color: string;
  count?: number;
  active: boolean;
  onClick?: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      title={onClick ? (active ? `Hide ${label}` : `Show ${label}`) : label}
      className={cx(
        "inline-flex min-h-touch items-center gap-1.5 rounded-box border px-2 text-[10px] font-bold uppercase tracking-widish md:min-h-0 md:py-0.5",
        active ? "border-castle-line text-slate-200" : "border-castle-line/50 text-castle-mute opacity-50",
      )}
    >
      <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full" style={{ background: color }} />
      <span className="truncate">{label}</span>
      {count !== undefined ? <span className="font-mono text-castle-mute">{count}</span> : null}
    </button>
  );
}
