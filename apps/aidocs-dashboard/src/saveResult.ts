// S1 (dashboard refactor, honest saves): one mapping from a config-save
// answer to {ok, summary, items}. The dashboard shows a success notice only
// when `ok` is true; otherwise it lists each failed item with its reason.
//
// Two inputs carry the per-operation reasons:
//   - a resolved answer: cli.py:cmd_dashboard_batch_config's
//     {ok, results[], errors[{setting_path, action, error, blocked_by?}], message}
//   - a rejected bridge call: the desktop bridge turns ok:false into an error
//     string, "<message>" followed by one "<setting_path>: <error>" line per op.
import type { ConfigSaveResponse } from "./dashboardApi";

export type SaveItem = { label: string; reason: string };
export type SaveOutcome = { ok: boolean; summary: string; items: SaveItem[] };

/** Failed items listed in a toast before "and N more". */
export const SAVE_FAILURE_MAX_LINES = 5;

export function resultFromBatch(resp: ConfigSaveResponse): SaveOutcome {
  const errors = Array.isArray(resp?.errors) ? resp.errors : [];
  const items = errors.map((e) => ({
    label: String(e?.setting_path || "(no setting)"),
    reason: String(e?.error || e?.blocked_by || "refused"),
  }));
  const ok = resp?.ok !== false && items.length === 0;
  const message = typeof resp?.message === "string" ? resp.message.trim() : "";
  return { ok, summary: message || (ok ? "Saved" : "Save failed"), items };
}

export function resultFromError(err: unknown): SaveOutcome {
  const text = err instanceof Error ? err.message : String(err);
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const summary = lines.shift() ?? "Save failed";
  const items = lines.map((line) => {
    const at = line.indexOf(": ");
    return at > 0 ? { label: line.slice(0, at), reason: line.slice(at + 2) } : { label: line, reason: "" };
  });
  return { ok: false, summary, items };
}

export function saveItemLine(item: SaveItem): string {
  return item.reason ? `${item.label}: ${item.reason}` : item.label;
}

/** Summary line, then one short line per failed item (capped), for the error toast. */
export function formatSaveFailure(outcome: SaveOutcome): string {
  const lines = [outcome.summary, ...outcome.items.slice(0, SAVE_FAILURE_MAX_LINES).map(saveItemLine)];
  const more = outcome.items.length - SAVE_FAILURE_MAX_LINES;
  if (more > 0) lines.push(`and ${more} more`);
  return lines.join("\n");
}
