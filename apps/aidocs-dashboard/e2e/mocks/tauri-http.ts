// MOCK-ONLY stand-in for @tauri-apps/plugin-http in the Playwright harness.
// Answers the gate's JSON-RPC tools/call shape from e2e/mocks/fixtures.ts;
// nothing leaves the page. Unknown tools answer ok:false so a page shows its
// honest refusal state instead of fake data.
import { gateTools } from "./fixtures";

export async function fetch(_url: string, init?: { body?: string }): Promise<Response> {
  let tool = "";
  try {
    tool = JSON.parse(String(init?.body ?? "{}"))?.params?.name ?? "";
  } catch {
    tool = "";
  }
  const answer = gateTools[tool] ?? { ok: false, _error: "harness_unmocked", _detail: tool };
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { structuredContent: answer } }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}
