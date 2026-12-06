import { defineConfig } from "@playwright/test";

// S2 mobile acceptance: the REAL shell + migrated pages over mock fixtures
// (e2e/harness.html via vite.config.e2e.ts), at 375, 390 and 1280 widths.
// Uses the system Microsoft Edge (channel "msedge"), so no browser download.
export default defineConfig({
  testDir: "e2e",
  testMatch: "**/*.pw.ts",
  outputDir: "e2e/.results",
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  use: {
    channel: "msedge",
    baseURL: "http://127.0.0.1:1430",
    trace: "off",
  },
  projects: [
    { name: "phone-375", use: { viewport: { width: 375, height: 812 }, hasTouch: true, isMobile: false } },
    { name: "phone-390", use: { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: false } },
    { name: "desktop-1280", use: { viewport: { width: 1280, height: 800 } } },
  ],
  webServer: {
    command: "npx vite --config vite.config.e2e.ts",
    url: "http://127.0.0.1:1430/e2e/harness.html",
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
