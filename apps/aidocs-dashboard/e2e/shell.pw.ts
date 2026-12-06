/**
 * S2 acceptance (Kestrel R0B): real rendered screenshots at 375, 390 and
 * 1280; no horizontal overflow; 44px targets on phones; focus-safe drawer;
 * keyboard reachability with visible focus; 200% text still fits.
 * Harness: e2e/harness.html (real shell + pages, mock-only fixtures).
 */
import { expect, test, type Page } from "@playwright/test";

const PAGES = [
  { name: "now", hash: "#/now", ready: "Execution Stream" },
  { name: "messages", hash: "#/messages", ready: "Ship S2 to the phone build?" },
  { name: "shell-policy", hash: "#/settings/shell", ready: "Command allow / deny ledger" },
] as const;

const isPhone = (page: Page) => (page.viewportSize()?.width ?? 0) < 768;

async function open(page: Page, hash: string, ready: string) {
  await page.goto(`/e2e/harness.html${hash}`);
  await expect(page.getByText(ready).first()).toBeVisible();
}

/** Every visible element must sit inside the viewport, unless it lives in a
 *  deliberate horizontal scroller (sub-nav, tab strip, the desktop grid). */
async function overflowOffenders(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const vw = document.documentElement.clientWidth;
    const out: string[] = [];
    const allowedScroller = 'nav[aria-label$=" pages"], [role="tablist"], .bash-policy-grid-wrap';
    const label = (el: Element) =>
      `${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}.${String((el as HTMLElement).className || "").split(" ").slice(0, 3).join(".")} "${(el.textContent || "").trim().slice(0, 30)}"`;
    if (document.documentElement.scrollWidth > vw + 1) out.push(`document ${document.documentElement.scrollWidth}>${vw}`);
    for (const el of Array.from(document.querySelectorAll<HTMLElement>("body *"))) {
      const cs = getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden") continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (el.closest(allowedScroller)) continue;
      if ((cs.overflowX === "auto" || cs.overflowX === "scroll") && el.scrollWidth > el.clientWidth + 1) {
        out.push(`scrolls sideways: ${label(el)} ${el.scrollWidth}>${el.clientWidth}`);
      }
      if (r.right > vw + 1 || r.left < -1) out.push(`outside viewport: ${label(el)} [${Math.round(r.left)},${Math.round(r.right)}] vw=${vw}`);
      if (out.length > 12) break;
    }
    return out;
  });
}

test.describe("S2 shell and pages", () => {
  for (const p of PAGES) {
    test(`${p.name}: renders, no horizontal overflow, screenshot`, async ({ page }, info) => {
      await open(page, p.hash, p.ready);
      expect(await overflowOffenders(page)).toEqual([]);
      await page.screenshot({ path: `e2e/screenshots/${info.project.name}/${p.name}.png` });
    });

    test(`${p.name}: 200% text still fits (no horizontal overflow)`, async ({ page }, info) => {
      await open(page, p.hash, p.ready);
      await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
      await page.waitForTimeout(100);
      expect(await overflowOffenders(page)).toEqual([]);
      await page.screenshot({ path: `e2e/screenshots/${info.project.name}/${p.name}-text200.png` });
    });
  }

  test("deep links resolve and the shell writes the canonical hash", async ({ page }) => {
    await page.goto("/e2e/harness.html#backlog-todo");
    await expect(page.getByText("not part of the S2 harness")).toBeVisible();
    await expect.poll(() => page.evaluate(() => window.location.hash)).toBe("#/work");
    await page.goto("/e2e/harness.html#/shell_policy");
    await expect(page.getByText("Command allow / deny ledger")).toBeVisible();
    await expect.poll(() => page.evaluate(() => window.location.hash)).toBe("#/settings/shell");
  });

  test("never calls a privileged Tauri command while browsing", async ({ page }) => {
    // Checked PER PAGE before navigating away (each load is a new document
    // with a fresh call log), and each page's guard is proven live by a
    // sentinel forbidden call through the same mock (Argus S2 #3).
    const PRIVILEGED = /approve|deny_escalation|freeze|batch_config|save_config|delete|conductor_start|setup_/;
    const calls = () => page.evaluate(() => (window.__harnessInvokes ?? []).map((c) => c.cmd));
    for (const p of PAGES) {
      // A fresh document per page (a hash-only goto would keep the previous
      // page's log, sentinel included), so each log starts at first render.
      await page.goto("about:blank");
      await open(page, p.hash, p.ready);
      const seen = await calls();
      expect(seen.filter((c) => PRIVILEGED.test(c)), `${p.name}: privileged calls`).toEqual([]);
      await page.evaluate(() =>
        (window as unknown as { __harnessInvoke: (cmd: string, args?: unknown) => Promise<unknown> }).__harnessInvoke(
          "approve_escalation",
          { requestId: "sentinel" },
        ),
      );
      const after = await calls();
      expect(after.filter((c) => PRIVILEGED.test(c)), `${p.name}: sentinel detected`).toEqual(["approve_escalation"]);
    }
  });

  test("malformed deep links open Now and never throw (first render + hashchange)", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    for (const bad of ["#/%", "#/%ZZ", "#/%E0%A4%A"]) {
      await page.goto(`/e2e/harness.html${bad}`);
      await expect(page.getByText("Execution Stream")).toBeVisible();
    }
    await open(page, "#/messages", "Ship S2 to the phone build?");
    await page.evaluate(() => {
      window.location.hash = "#/%E0%A4%A";
    });
    await page.waitForTimeout(100);
    await expect(page.getByText("Ship S2 to the phone build?")).toBeVisible(); // malformed keeps the page
    await page.evaluate(() => {
      window.location.hash = "";
    });
    await expect(page.getByText("Execution Stream")).toBeVisible(); // empty -> Now (mirrors App)
    expect(errors).toEqual([]);
  });
});

test.describe("S2 phone navigation", () => {
  test.beforeEach(({ page }) => {
    test.skip(!isPhone(page), "phone-only checks");
  });

  test("rail hidden, bottom nav visible, 44px targets", async ({ page }) => {
    await open(page, "#/now", "Execution Stream");
    await expect(page.getByRole("complementary", { name: "Main navigation" })).toBeHidden();
    const bottom = page.getByRole("navigation", { name: "Primary" });
    await expect(bottom).toBeVisible();
    const targets = [
      page.getByRole("button", { name: "Open navigation" }),
      page.getByRole("button", { name: "Open command palette" }),
      page.getByRole("button", { name: "Refresh snapshot" }),
      ...(await bottom.getByRole("button").all()),
    ];
    for (const t of targets) {
      const box = await t.boundingBox();
      expect(box, await t.textContent()).not.toBeNull();
      expect(Math.round(box!.height)).toBeGreaterThanOrEqual(44);
      expect(Math.round(box!.width)).toBeGreaterThanOrEqual(44);
    }
  });

  test("sub-nav and Shell Policy controls are 44px targets", async ({ page }) => {
    await open(page, "#/settings/shell", "Command allow / deny ledger");
    const sub = page.getByRole("navigation", { name: "Settings pages" });
    for (const b of await sub.getByRole("button").all()) {
      expect(Math.round((await b.boundingBox())!.height)).toBeGreaterThanOrEqual(44);
    }
    for (const b of await page.getByRole("group", { name: "Edit layer" }).getByRole("button").all()) {
      expect(Math.round((await b.boundingBox())!.height)).toBeGreaterThanOrEqual(44);
    }
    const cell = page.locator("td.bash-cell-editable").first();
    expect(Math.round((await cell.boundingBox())!.height)).toBeGreaterThanOrEqual(44);
  });

  test("Shell Policy cards: nothing overlaps, every command is a labelled box", async ({ page }, info) => {
    await open(page, "#/settings/shell", "Command allow / deny ledger");
    const header = (await page.locator(".bash-policy-header").boundingBox())!;
    const controls = (await page.locator(".bash-policy-controls").boundingBox())!;
    expect(header.y + header.height).toBeLessThanOrEqual(controls.y + 1);
    const row = page.locator(".bash-policy-grid tbody tr").filter({ hasText: "psql" });
    await row.scrollIntoViewIfNeeded();
    await expect(row).toBeVisible();
    const labels = await row.locator("td[data-label]").evaluateAll((tds) =>
      tds.map((td) => getComputedStyle(td, "::before").content.replace(/"/g, "")),
    );
    expect(labels).toEqual(["factory", "global", "project", "session", "effective"]);
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/shell-policy-cards.png` });
  });

  test("drawer: focus moves in, Tab stays inside, Escape closes, focus returns", async ({ page }, info) => {
    await open(page, "#/now", "Execution Stream");
    const menu = page.getByRole("button", { name: "Open navigation" });
    await menu.click();
    const dialog = page.getByRole("dialog", { name: "Navigation" });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Close navigation" })).toBeFocused();
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/drawer.png` });
    for (let i = 0; i < 25; i++) {
      await page.keyboard.press("Tab");
      expect(await page.evaluate(() => !!document.activeElement?.closest('[role="dialog"]'))).toBe(true);
    }
    for (let i = 0; i < 5; i++) {
      await page.keyboard.press("Shift+Tab");
      expect(await page.evaluate(() => !!document.activeElement?.closest('[role="dialog"]'))).toBe(true);
    }
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
    await expect(menu).toBeFocused();
  });

  test("phone -> desktop -> phone with the drawer open (Argus S2 #2)", async ({ page }, info) => {
    const phone = page.viewportSize()!;
    await open(page, "#/messages", "Ship S2 to the phone build?");
    await page.getByRole("button", { name: "Open navigation" }).click();
    const dialog = page.getByRole("dialog", { name: "Navigation" });
    await expect(dialog).toBeVisible();

    await page.setViewportSize({ width: 1280, height: 800 });
    await expect(dialog).toHaveCount(0);
    expect(await page.evaluate(() => !!document.querySelector("main")?.closest('[aria-hidden="true"]'))).toBe(false);
    const rail = page.getByRole("complementary", { name: "Main navigation" });
    await expect(rail).toBeVisible();
    await expect(rail.getByRole("button", { name: "Messages" })).toBeFocused();
    // Tab moves through VISIBLE controls only, outside any dialog.
    for (let i = 0; i < 8; i++) {
      await page.keyboard.press("Tab");
      const state = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        return {
          rendered: !!el && el !== document.body && el.getClientRects().length > 0,
          inDialog: !!el?.closest('[role="dialog"]'),
        };
      });
      expect(state).toEqual({ rendered: true, inDialog: false });
    }
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/resize-to-desktop.png` });

    await page.setViewportSize(phone);
    await expect(rail).toBeHidden();
    const menu = page.getByRole("button", { name: "Open navigation" });
    await menu.click();
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Close navigation" })).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(menu).toBeFocused();
  });

  test("drawer navigates every section and closes", async ({ page }) => {
    await open(page, "#/now", "Execution Stream");
    await page.getByRole("navigation", { name: "Primary" }).getByRole("button", { name: /More/ }).click();
    const dialog = page.getByRole("dialog", { name: "Navigation" });
    for (const label of ["Now", "Messages", "Activity", "Agents", "Work", "Memory"]) {
      await expect(dialog.getByRole("button", { name: label, exact: true })).toBeVisible();
    }
    // Settings carries the pending-escalation badge ("Settings 1 pending").
    const settings = dialog.getByRole("button", { name: /^Settings/ });
    await expect(settings).toBeVisible();
    await settings.click();
    await expect(dialog).toBeHidden();
    await expect(page.getByRole("navigation", { name: "Settings pages" })).toBeVisible();
  });
});

test.describe("S2 desktop navigation", () => {
  test.beforeEach(({ page }) => {
    test.skip(isPhone(page), "desktop-only checks");
  });

  test("rail visible with 7 sections, bottom nav hidden, rail collapses", async ({ page }, info) => {
    await open(page, "#/now", "Execution Stream");
    const rail = page.getByRole("complementary", { name: "Main navigation" });
    await expect(rail).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Primary" })).toBeHidden();
    await expect(rail.getByRole("navigation", { name: "Sections" }).getByRole("button")).toHaveCount(7);
    expect(Math.round((await rail.boundingBox())!.width)).toBe(200);
    await rail.getByRole("button", { name: "Collapse navigation" }).click();
    expect(Math.round((await rail.boundingBox())!.width)).toBe(56);
    await page.screenshot({ path: `e2e/screenshots/${info.project.name}/rail-collapsed.png` });
    await rail.getByRole("button", { name: "Expand navigation" }).click();
    expect(Math.round((await rail.boundingBox())!.width)).toBe(200);
  });

  test("top bar controls never overlap (normal and 200% text)", async ({ page }) => {
    await open(page, "#/now", "Execution Stream");
    const overlaps = () =>
      page.evaluate(() => {
        const bar = document.querySelector('button[title^="Open command palette"]')?.parentElement;
        if (!bar) return ["no top bar"];
        const boxes = Array.from(bar.children)
          .map((el) => ({ el, r: el.getBoundingClientRect() }))
          .filter(({ r }) => r.width > 0 && r.height > 0);
        const out: string[] = [];
        for (let i = 0; i < boxes.length; i++) {
          for (let j = i + 1; j < boxes.length; j++) {
            const a = boxes[i].r;
            const b = boxes[j].r;
            const sameRow = a.top < b.bottom - 1 && b.top < a.bottom - 1;
            if (sameRow && a.left < b.right - 1 && b.left < a.right - 1) {
              out.push(`${(boxes[i].el.textContent || "").slice(0, 20)} x ${(boxes[j].el.textContent || "").slice(0, 20)}`);
            }
          }
        }
        return out;
      });
    expect(await overlaps()).toEqual([]);
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await page.waitForTimeout(100);
    expect(await overlaps()).toEqual([]);
  });

  test("keyboard: sections reachable by Tab with a visible focus ring", async ({ page }) => {
    await open(page, "#/now", "Execution Stream");
    const seen = new Set<string>();
    for (let i = 0; i < 20; i++) {
      await page.keyboard.press("Tab");
      const info = await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el) return null;
        const cs = getComputedStyle(el);
        return { text: (el.textContent || "").trim(), inRail: !!el.closest('[aria-label="Main navigation"]'), outline: cs.outlineStyle };
      });
      if (info?.inRail) {
        expect(info.outline, `focus ring on ${info.text}`).not.toBe("none");
        seen.add(info.text);
      }
    }
    // Settings carries a pending badge, so its text is "Settings<count>".
    for (const label of ["Now", "Messages", "Activity", "Settings"]) {
      expect([...seen].some((text) => text.startsWith(label)), label).toBe(true);
    }
    await page.keyboard.press("Enter");
  });
});
