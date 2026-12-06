// MOCK-ONLY stand-in for @tauri-apps/api/core in the Playwright harness.
// No Tauri runtime, no privileged command: every invoke resolves to an inert
// answer and is recorded so a spec can assert nothing unexpected was called.
// The read-only graph reads (dashboard-graphs) answer from deterministic mock
// data so the Memory and Code Graph pages can be exercised.
import { codeGraph, memoryDetail, memoryGraph } from "./graphs";

declare global {
  interface Window {
    __harnessInvokes?: Array<{ cmd: string; args?: unknown }>;
  }
}

const READS: Record<string, (args: Record<string, unknown>) => unknown> = {
  memory_kg_graph: memoryGraph,
  memory_kg_get: memoryDetail,
  code_graph: codeGraph,
};

export async function invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  (window.__harnessInvokes ??= []).push({ cmd, args });
  const read = READS[cmd];
  return (read ? read(args ?? {}) : null) as T;
}

export function isTauri(): boolean {
  return false;
}

// The spec fires a SENTINEL forbidden call through the very same mock, to
// prove its per-page guard really detects one (Argus S2 #3b).
(window as unknown as { __harnessInvoke?: typeof invoke }).__harnessInvoke = invoke;
