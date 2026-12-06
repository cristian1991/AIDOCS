/**
 * Compact, boxy shared primitives (dashboard S2). Square-ish 1px boxes,
 * uppercase mint labels, small chips, dense tables that fall back to cards
 * on phones. Platform-neutral: no Tauri, no gate calls, no auth — both the
 * Tauri exe and the web bundle render these unchanged.
 *
 * Responsiveness is CSS-only (Tailwind `md:` classes), never matchMedia, so
 * jsdom tests and the real browser see the same DOM.
 */
import { useRef, type KeyboardEvent, type ReactNode } from "react";

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

export type Tone = "ok" | "warn" | "danger" | "info" | "flow" | "muted";

const CHIP_TONE: Record<Tone, string> = {
  ok: "border-castle-allow/40 text-castle-allow",
  warn: "border-castle-warn/40 text-castle-warn",
  danger: "border-castle-deny/40 text-castle-deny",
  info: "border-castle-info/40 text-castle-info",
  flow: "border-castle-flow/40 text-castle-flow",
  muted: "border-castle-line text-castle-mute",
};

const DOT_TONE: Record<Tone, string> = {
  ok: "bg-castle-allow",
  warn: "bg-castle-warn",
  danger: "bg-castle-deny",
  info: "bg-castle-info",
  flow: "bg-castle-flow",
  muted: "bg-castle-mute",
};

// ── Chip ────────────────────────────────────────────────────────────

export function Chip({
  children,
  tone = "muted",
  dot = false,
  title,
  className,
}: {
  children: ReactNode;
  tone?: Tone;
  dot?: boolean;
  title?: string;
  className?: string;
}) {
  return (
    <span
      title={title}
      data-tone={tone}
      className={cx(
        "inline-flex max-w-full items-center gap-1 rounded-box border px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-widish",
        CHIP_TONE[tone],
        className,
      )}
    >
      {dot ? <span aria-hidden="true" className={cx("h-1.5 w-1.5 shrink-0 rounded-full", DOT_TONE[tone])} /> : null}
      <span className="truncate">{children}</span>
    </span>
  );
}

// ── Box / Section ───────────────────────────────────────────────────

export function Box({
  title,
  actions,
  dense = false,
  className,
  bodyClassName,
  children,
  "aria-label": ariaLabel,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  dense?: boolean;
  className?: string;
  bodyClassName?: string;
  children?: ReactNode;
  "aria-label"?: string;
}) {
  return (
    <section
      aria-label={ariaLabel ?? (typeof title === "string" ? title : undefined)}
      className={cx("min-w-0 rounded-box border border-castle-line bg-castle-panel", className)}
    >
      {title || actions ? (
        <header className="flex min-h-row flex-wrap items-center justify-between gap-2 border-b border-castle-line px-pad-2 py-1">
          {title ? (
            <h2 className="min-w-0 truncate text-[11px] font-black uppercase tracking-widest text-castle-allow">{title}</h2>
          ) : (
            <span />
          )}
          {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
        </header>
      ) : null}
      <div className={cx(dense ? "p-pad-1" : "p-pad-2", bodyClassName)}>{children}</div>
    </section>
  );
}

export function Section({ title, children, className }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <div className={cx("flex min-w-0 flex-col gap-3", className)}>
      {title ? <h2 className="text-[11px] font-black uppercase tracking-widest text-castle-mute">{title}</h2> : null}
      {children}
    </div>
  );
}

// ── StatTile ────────────────────────────────────────────────────────

const STAT_TONE: Record<Tone, string> = {
  ok: "text-castle-allow",
  warn: "text-castle-warn",
  danger: "text-castle-deny",
  info: "text-castle-info",
  flow: "text-castle-flow",
  muted: "text-slate-100",
};

export function StatTile({
  label,
  value,
  hint,
  tone = "muted",
  className,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: Tone;
  className?: string;
}) {
  return (
    <div className={cx("min-w-0 rounded-box border border-castle-line bg-black/20 px-pad-2 py-pad-1", className)}>
      <div className="truncate text-[10px] font-bold uppercase tracking-widest text-castle-mute">{label}</div>
      <div className={cx("mt-0.5 truncate font-mono text-lg font-bold", STAT_TONE[tone])}>{value}</div>
      {hint ? <div className="truncate text-[11px] text-castle-mute">{hint}</div> : null}
    </div>
  );
}

// ── Button ──────────────────────────────────────────────────────────

export type ButtonVariant = "outline" | "primary" | "danger" | "ghost";

const BUTTON_VARIANT: Record<ButtonVariant, string> = {
  outline: "border-castle-line bg-white/[0.03] text-slate-200 hover:bg-white/[0.07]",
  primary: "border-castle-allow bg-castle-allow text-castle-bg hover:bg-castle-allow/90",
  danger: "border-castle-deny/50 bg-transparent text-castle-deny hover:bg-castle-deny/10",
  ghost: "border-transparent bg-transparent text-castle-mute hover:text-slate-100",
};

export function Button({
  children,
  variant = "outline",
  onClick,
  disabled,
  title,
  type = "button",
  className,
  "aria-label": ariaLabel,
}: {
  children: ReactNode;
  variant?: ButtonVariant;
  onClick?: () => void;
  disabled?: boolean;
  title?: string;
  type?: "button" | "submit";
  className?: string;
  "aria-label"?: string;
}) {
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      title={title}
      aria-label={ariaLabel}
      className={cx(
        // 44px touch target below md, compact 36px row from md up.
        "inline-flex min-h-touch items-center justify-center gap-1.5 rounded-box border px-3 text-xs font-bold uppercase tracking-widish transition md:min-h-row",
        "focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-castle-allow",
        "disabled:cursor-not-allowed disabled:opacity-50",
        BUTTON_VARIANT[variant],
        className,
      )}
    >
      {children}
    </button>
  );
}

// ── Tabs ────────────────────────────────────────────────────────────

export type TabItem<K extends string = string> = { key: K; label: string; badge?: number };

export function Tabs<K extends string>({
  items,
  value,
  onChange,
  label,
  className,
}: {
  items: Array<TabItem<K>>;
  value: K;
  onChange: (key: K) => void;
  label: string;
  className?: string;
}) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
    const current = items.findIndex((item) => item.key === value);
    const step = event.key === "ArrowRight" ? 1 : -1;
    const next = (current + step + items.length) % items.length;
    event.preventDefault();
    onChange(items[next].key);
    refs.current[next]?.focus();
  };
  return (
    <div
      role="tablist"
      aria-label={label}
      onKeyDown={onKeyDown}
      // Scrolls sideways INSIDE itself; never widens the page.
      className={cx("flex min-w-0 max-w-full gap-1 overflow-x-auto border-b border-castle-line", className)}
    >
      {items.map((item, index) => {
        const selected = item.key === value;
        return (
          <button
            key={item.key}
            ref={(el) => {
              refs.current[index] = el;
            }}
            type="button"
            role="tab"
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(item.key)}
            className={cx(
              "inline-flex min-h-touch shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 px-3 text-[11px] font-bold uppercase tracking-widest md:min-h-row",
              "focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-castle-allow",
              selected ? "border-castle-allow text-castle-allow" : "border-transparent text-castle-mute hover:text-slate-200",
            )}
          >
            {item.label}
            {item.badge ? <span className="font-mono text-[10px] text-castle-warn">{item.badge}</span> : null}
          </button>
        );
      })}
    </div>
  );
}

// ── PageHeader ──────────────────────────────────────────────────────

export function PageHeader({
  title,
  eyebrow,
  subtitle,
  actions,
}: {
  title: string;
  eyebrow?: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-castle-line px-pad-3 py-pad-2">
      <div className="min-w-0">
        {eyebrow ? (
          <div className="text-[10px] font-black uppercase tracking-widest text-castle-allow">{eyebrow}</div>
        ) : null}
        <h1 className="truncate text-lg font-black tracking-tight text-white md:text-xl">{title}</h1>
        {subtitle ? <div className="text-xs text-castle-mute">{subtitle}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

// ── DataTable (dense table from md, stacked cards below) ────────────

export type Column<T> = {
  key: string;
  label: string;
  render?: (row: T) => ReactNode;
  mono?: boolean;
  /** Hide this column in the phone card view (e.g. a long secondary id). */
  hideOnMobile?: boolean;
  className?: string;
};

function cellValue<T>(column: Column<T>, row: T): ReactNode {
  if (column.render) return column.render(row);
  const value = (row as Record<string, unknown>)[column.key];
  return value === null || value === undefined ? "—" : String(value);
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  empty = "Nothing to show.",
  caption,
}: {
  columns: Array<Column<T>>;
  rows: T[];
  rowKey: (row: T) => string;
  empty?: ReactNode;
  caption?: string;
}) {
  if (rows.length === 0) {
    return <div className="px-pad-2 py-pad-2 text-xs text-castle-mute">{empty}</div>;
  }
  return (
    <div className="min-w-0">
      <div className="hidden overflow-x-auto md:block">
        <table className="w-full border-collapse text-left text-xs">
          {caption ? <caption className="sr-only">{caption}</caption> : null}
          <thead>
            <tr className="border-b border-castle-line">
              {columns.map((column) => (
                <th
                  key={column.key}
                  scope="col"
                  className="h-row whitespace-nowrap px-pad-1 text-[10px] font-black uppercase tracking-widest text-castle-allow"
                >
                  {column.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={rowKey(row)} className="border-b border-castle-line last:border-b-0 hover:bg-white/[0.02]">
                {columns.map((column) => (
                  <td
                    key={column.key}
                    className={cx(
                      "h-row px-pad-1 align-middle text-slate-200",
                      column.mono && "font-mono text-[11px] text-castle-mute",
                      column.className,
                    )}
                  >
                    {cellValue(column, row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <ul className="flex flex-col gap-2 md:hidden" aria-label={caption}>
        {rows.map((row) => (
          <li key={rowKey(row)} className="rounded-box border border-castle-line bg-black/20 px-pad-2 py-pad-1">
            <dl className="grid grid-cols-[minmax(0,40%)_minmax(0,1fr)] gap-x-2 gap-y-1">
              {columns
                .filter((column) => !column.hideOnMobile)
                .map((column) => (
                  <div key={column.key} className="contents">
                    <dt className="truncate text-[10px] font-bold uppercase tracking-widest text-castle-mute">
                      {column.label}
                    </dt>
                    <dd
                      className={cx(
                        "min-w-0 break-words text-xs text-slate-200",
                        column.mono && "font-mono text-[11px] text-castle-mute",
                      )}
                    >
                      {cellValue(column, row)}
                    </dd>
                  </div>
                ))}
            </dl>
          </li>
        ))}
      </ul>
    </div>
  );
}
