/**
 * Live / Events numbers — LIVE-NUMBERS (2026-11-15).
 *
 * Every count the Live and Events pages show comes from the SERVER
 * (`execution.summary.window`, folded by execution_event_retention.display_class),
 * never from a dashboard name list or the 200 rows on screen. The two pages read
 * the same helper, so they cannot disagree.
 */
import { laneIdOfEvent } from "./laneStream";

/** Server-side display class stamped on each event row. */
export type DisplayClass = "blocked" | "failed" | "strike" | "quiet" | "normal";

export type ExecutionTiles = {
  total: number;
  tool_calls: number;
  blocked: number;
  failed: number;
  strikes: number;
  quiet: number;
  seconds?: number;
};

type SummaryLike = { window?: Partial<ExecutionTiles> | null } | null | undefined;

/** Windowed tiles, or null when the gate predates `summary.window` (render "—",
 * never an all-time total under a "last 1h" label). */
export function windowTiles(summary: SummaryLike): ExecutionTiles | null {
  const w = summary?.window;
  if (!w || typeof w.total !== "number") return null;
  return {
    total: w.total ?? 0,
    tool_calls: w.tool_calls ?? 0,
    blocked: w.blocked ?? 0,
    failed: w.failed ?? 0,
    strikes: w.strikes ?? 0,
    quiet: w.quiet ?? 0,
    seconds: w.seconds,
  };
}

/** "last 1h" for 3600, "last 15m" for 900 … */
export function windowLabel(seconds: number | undefined): string {
  const s = seconds ?? 3600;
  if (s % 3600 === 0) return `last ${s / 3600}h`;
  if (s % 60 === 0) return `last ${s / 60}m`;
  return `last ${s}s`;
}

type EventLike = {
  event_kind?: string | null;
  status?: string | null;
  observed_at?: string | null;
  display_class?: DisplayClass | string | null;
  payload?: Record<string, unknown> | null;
  [key: string]: unknown;
};

type ExecutionLike<E> = { recent?: E[] | null; recent_signal?: E[] | null } | null | undefined;

/** The stream to render: signal rows by default (quiet kinds filtered server-side,
 * so the cap buys signal), everything when "show mechanical" is on. An older gate
 * without `recent_signal` falls back to `recent`. */
export function streamRows<E>(execution: ExecutionLike<E>, showMechanical: boolean): E[] {
  if (showMechanical) return execution?.recent ?? [];
  return execution?.recent_signal ?? execution?.recent ?? [];
}

/** Failures-only filter: the server's class decides; a row from an older gate
 * without `display_class` falls back to its status. */
export function isFailureRow(event: EventLike): boolean {
  const cls = event.display_class;
  if (cls) return cls === "blocked" || cls === "failed" || cls === "strike";
  const status = String(event.status ?? "");
  return status === "failed" || status === "blocked" || status === "refused" || status === "denied";
}

/** The lane an event belongs to, or null — never an empty label. */
export function eventLaneLabel(event: EventLike): string | null {
  return laneIdOfEvent(event)?.trim() || null;
}

/** Lanes with an event in the last `windowMs` — the only "genuinely live" signal
 * the snapshot carries (runnable/blocked on a finished plan are leftover state). */
export function liveLaneIds(events: EventLike[], nowMs: number, windowMs = 120_000): Set<string> {
  const out = new Set<string>();
  for (const e of events) {
    const lane = eventLaneLabel(e);
    if (!lane) continue;
    const t = Date.parse(String(e.observed_at ?? ""));
    if (Number.isFinite(t) && nowMs - t <= windowMs) out.add(lane);
  }
  return out;
}
