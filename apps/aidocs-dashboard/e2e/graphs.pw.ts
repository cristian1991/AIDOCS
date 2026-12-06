/**
 * dashboard-graphs acceptance: the Memory and Code Graph pages over mock data
 * (e2e/mocks/graphs.ts), at 375, 390 and 1280.
 *
 *  - no ring: node distances from the centroid vary (a ring scores ~0);
 *  - caps: the overview shows at most 150 nodes and stays there however many
 *    expansions bring new nodes in;
 *  - search and the kind legend refetch server-side;
 *  - click expands a node's neighbourhood;
 *  - phones get the list first, the graph is one tap away, nothing overflows.
 */
import { expect, test, type Page } from "@playwright/test";
import { radiusSpread } from "../src/graphModel";

const CAP = 150;
const isPhone = (page: Page) => (page.viewportSize()?.width ?? 0) < 768;

/**
 * The graph is laid out and REVEALED: nodes present, the "Laying out" veil
 * gone, and positions no longer moving. (An empty canvas is "ready" at once,
 * so data-ready alone would pass before the real graph even arrived.)
 */
async function ready(page: Page, name: string, timeout = 30_000) {
  const canvas = page.locator(`[data-testid="graph-canvas-${name}"]`);
  await expect(canvas).toHaveAttribute("data-ready", "1", { timeout });
  await expect(canvas).not.toHaveAttribute("data-node-count", "0", { timeout });
  await expect(canvas.locator("xpath=..").getByText("Laying out…")).toHaveCount(0, { timeout });
  await expect(canvas).toHaveAttribute("data-ready", "1", { timeout });
  await settle(page, name);
}

const count = (page: Page, name: string) =>
  page.evaluate((n) => window.__aidocsGraph?.[n]?.count() ?? -1, name);
const ids = (page: Page, name: string) => page.evaluate((n) => window.__aidocsGraph?.[n]?.ids() ?? [], name);
const spread = async (page: Page, name: string) =>
  radiusSpread(await page.evaluate((n) => window.__aidocsGraph?.[n]?.positions() ?? [], name));

/** Physics stays on after the reveal; wait until the nodes stop drifting. */
async function settle(page: Page, name: string) {
  await expect
    .poll(
      async () => {
        const a = await page.evaluate((n) => window.__aidocsGraph?.[n]?.positions() ?? [], name);
        await page.waitForTimeout(250);
        const b = await page.evaluate((n) => window.__aidocsGraph?.[n]?.positions() ?? [], name);
        if (!a.length || a.length !== b.length) return Infinity;
        return Math.max(...a.map((p, i) => Math.hypot(p.x - b[i].x, p.y - b[i].y)));
      },
      { timeout: 20_000 },
    )
    .toBeLessThan(1);
}

async function clickNode(page: Page, name: string, id: string) {
  await settle(page, name);
  const pos = await page.evaluate(([n, i]) => window.__aidocsGraph?.[n]?.domPosition(i) ?? null, [name, id] as const);
  expect(pos, `node ${id} has a position`).not.toBeNull();
  await page.mouse.click(pos!.x, pos!.y);
}

const focusCalls = (page: Page) =>
  page.evaluate(() =>
    (window.__harnessInvokes ?? [])
      .filter((c) => c.cmd === "memory_kg_graph" && (c.args as { focus?: string })?.focus)
      .map((c) => (c.args as { focus: string }).focus),
  );

async function overflowOffenders(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const vw = document.documentElement.clientWidth;
    const out: string[] = [];
    if (document.documentElement.scrollWidth > vw + 1) out.push(`document ${document.documentElement.scrollWidth}>${vw}`);
    for (const el of Array.from(document.querySelectorAll<HTMLElement>("body *"))) {
      const cs = getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden") continue;
      if (el.closest('nav[aria-label$=" pages"], [role="tablist"]')) continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (r.right > vw + 1 || r.left < -1) out.push(`${el.tagName.toLowerCase()}.${String(el.className).slice(0, 40)} [${Math.round(r.left)},${Math.round(r.right)}]`);
      if (out.length > 8) break;
    }
    return out;
  });
}

test.describe("Memory graph (desktop)", () => {
  test.beforeEach(({ page }) => {
    test.skip(isPhone(page), "desktop graph checks");
  });

  test("bounded overview, laid out, not a ring", async ({ page }, info) => {
    const t0 = Date.now();
    await page.goto("/e2e/harness.html#/memory/graph");
    // Revealed within budget: never an endless "Laying out" (mock store: 400
    // memories, 2,359 keywords, 156 units -> 150 nodes on screen).
    await ready(page, "memory", 15_000);
    const revealMs = Date.now() - t0;
    info.annotations.push({ type: "reveal_ms", description: String(revealMs) });
    console.log(`[reveal] memory desktop ${info.project.name}: ${revealMs} ms`);
    expect(revealMs).toBeLessThan(15_000);
    await expect(page.getByText("Laying out…")).toHaveCount(0);
    expect(await count(page, "memory")).toBe(CAP);
    const s = await spread(page, "memory");
    expect(s, `radius spread ${s.toFixed(3)} (a ring is ~0)`).toBeGreaterThan(0.15);
    await expect(page.getByTestId("memory-graph-counts")).toContainText("150 shown");
    await expect(page.getByTestId("memory-graph-counts")).toContainText("2359 keywords folded into links");
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/memory-graph.png` });
  });

  test("click expands a memory and the 150-node cap holds across expansions", async ({ page }, info) => {
    await page.goto("/e2e/harness.html#/memory/graph");
    await ready(page, "memory");
    const before = new Set(await ids(page, "memory"));
    for (let round = 0; round < 3; round++) {
      const current = await ids(page, "memory");
      const target = current.find((id) => id.startsWith("mem:") && !id.startsWith("more:")) as string;
      const calls = (await focusCalls(page)).length;
      await clickNode(page, "memory", current[round * 7] ?? target);
      await expect.poll(async () => (await focusCalls(page)).length).toBeGreaterThan(calls);
      await ready(page, "memory");
      expect(await count(page, "memory")).toBeLessThanOrEqual(CAP);
    }
    const after = await ids(page, "memory");
    expect(after.some((id) => !before.has(id) && id.startsWith("mem:")), "expansion brought new memories").toBe(true);
    expect(after.some((id) => id.startsWith("more:")), "a +N more node is shown").toBe(true);
    await expect(page.getByRole("dialog", { name: "Memory detail" })).toBeVisible();
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/memory-expanded.png` });
  });

  test("search and the kind legend filter on the server", async ({ page }) => {
    await page.goto("/e2e/harness.html#/memory/graph");
    await ready(page, "memory");
    await page.getByRole("searchbox", { name: "Search memories" }).fill("memory 01");
    await expect(page.getByTestId("graph-canvas-memory")).toHaveAttribute("data-node-count", "10");
    await ready(page, "memory");
    expect(await count(page, "memory")).toBe(10);
    await page.getByRole("searchbox", { name: "Search memories" }).fill("");
    await expect(page.getByTestId("graph-canvas-memory")).toHaveAttribute("data-node-count", String(CAP));
    await page.getByRole("group", { name: "Memory kinds" }).getByRole("button", { name: /caveat/ }).click();
    await expect
      .poll(() =>
        page.evaluate(() => {
          const last = (window.__harnessInvokes ?? []).filter((c) => c.cmd === "memory_kg_graph").pop();
          return ((last?.args as { kinds?: string[] })?.kinds ?? []).join(",");
        }),
      )
      .not.toContain("caveat");
  });
});

test.describe("Memory graph (phone)", () => {
  test.beforeEach(({ page }) => {
    test.skip(!isPhone(page), "phone checks");
  });

  test("list first, graph one tap away, no horizontal overflow", async ({ page }, info) => {
    await page.goto("/e2e/harness.html#/memory/graph");
    const list = page.getByRole("list", { name: "Memory list" });
    await expect(list).toBeVisible();
    await expect(list.getByRole("button")).toHaveCount(CAP);
    await expect(page.getByTestId("graph-canvas-memory")).toBeHidden();
    expect(await overflowOffenders(page)).toEqual([]);
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/memory-list.png` });
    await page.getByRole("group", { name: "View" }).getByRole("button", { name: "Graph" }).click();
    await expect(page.getByTestId("graph-canvas-memory")).toBeVisible();
    const t0 = Date.now();
    await ready(page, "memory", 15_000);
    const revealMs = Date.now() - t0;
    console.log(`[reveal] memory phone ${info.project.name}: ${revealMs} ms after tapping Graph`);
    expect(revealMs).toBeLessThan(15_000);
    await expect(page.getByText("Laying out…")).toHaveCount(0);
    expect(await spread(page, "memory")).toBeGreaterThan(0.15);
    await expect(list).toBeHidden();
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/memory-graph-phone.png` });
  });

  test("a list row opens the memory as a bottom sheet", async ({ page }) => {
    await page.goto("/e2e/harness.html#/memory/graph");
    await page.getByRole("list", { name: "Memory list" }).getByRole("button").first().click();
    const sheet = page.getByRole("dialog", { name: "Memory detail" });
    await expect(sheet).toBeVisible();
    await expect(sheet).toContainText("Body of mem/");
    await sheet.getByRole("button", { name: "Close detail" }).click();
    await expect(sheet).toBeHidden();
  });
});

test.describe("Code graph", () => {
  test("search a file, focus it, expand under the cap, map a module", async ({ page }, info) => {
    await page.goto("/e2e/harness.html#/memory/code");
    await page.getByRole("searchbox", { name: "Search files and symbols" }).fill("mod00");
    const results = page.getByRole("list", { name: "Search results" });
    await expect(results).toBeVisible();
    await results.getByRole("button").first().click();
    await expect(results).toBeHidden();
    if (isPhone(page)) {
      // phones: the neighbourhood lands in the list (the focus + 20 + "+9 more")
      await expect(page.getByRole("list", { name: "Code list" }).getByRole("button")).toHaveCount(22);
      expect(await overflowOffenders(page)).toEqual([]);
      await page.screenshot({ path: `e2e/screenshots/${info.project.name}/code-list.png` });
      // ...and the graph is one tap away
      await page.getByRole("dialog", { name: "Code detail" }).getByRole("button", { name: "Close detail" }).click();
      await page.getByRole("group", { name: "View" }).getByRole("button", { name: "Graph" }).click();
      await ready(page, "code");
      expect(await count(page, "code")).toBe(22);
      await page.screenshot({ path: `e2e/screenshots/${info.project.name}/code-graph-phone.png` });
      return;
    }
    await ready(page, "code");
    expect(await count(page, "code")).toBe(22);
    const first = await ids(page, "code");
    await clickNode(page, "code", first.find((id) => id.startsWith("file:") && id !== first[0]) as string);
    await expect.poll(() => count(page, "code")).toBeGreaterThan(22);
    expect(await count(page, "code")).toBeLessThanOrEqual(CAP);
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/code-file.png` });
    await page.getByRole("combobox", { name: "Module" }).selectOption("pkg");
    await page.getByRole("button", { name: "Map module pkg" }).click();
    await expect(page.getByTestId("graph-canvas-code")).toHaveAttribute("data-node-count", "60");
    await ready(page, "code");
    const s = await spread(page, "code");
    expect(s, `radius spread ${s.toFixed(3)}`).toBeGreaterThan(0.15);
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/code-module.png` });
  });

  test("a degraded read and a capped fan-in are shown, never a clean answer (Argus G1)", async ({ page }, info) => {
    await page.goto("/e2e/harness.html#/memory/code");
    await page.getByRole("searchbox", { name: "Search files and symbols" }).fill("mod013");
    await page.getByRole("list", { name: "Search results" }).getByRole("button", { name: /^mod013\.py/ }).click();
    const detail = page.getByRole("dialog", { name: "Code detail" });
    await expect(detail).toContainText("400+ dependents");
    await expect(detail).toContainText("? dependencies");
    await expect(page.getByRole("status", { name: "Partial data" })).toContainText("dependencies");
    await expect(page.getByTestId("code-graph-counts")).toContainText("? call sites");
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/code-degraded.png` });
  });
});
