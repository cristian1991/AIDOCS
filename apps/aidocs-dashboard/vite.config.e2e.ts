import path from "node:path";

import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Playwright-only dev server for e2e/harness.html (S2 mobile checks).
// MOCK-ONLY: the Tauri core + HTTP plugin are aliased to e2e/mocks, so no
// privileged command and no gate request can leave the page, and the real
// login (App.tsx) is never mounted. Not used by `build` or `build:web`.
export default defineConfig({
  plugins: [react()],
  define: {
    __AIDOCS_WEB__: JSON.stringify(false),
    __APP_VERSION__: JSON.stringify("harness"),
    __BUILD_SHA__: JSON.stringify("s2"),
  },
  resolve: {
    alias: {
      "@tauri-apps/api/core": path.resolve(__dirname, "e2e/mocks/tauri-core.ts"),
      "@tauri-apps/plugin-http": path.resolve(__dirname, "e2e/mocks/tauri-http.ts"),
    },
  },
  clearScreen: false,
  server: {
    host: "127.0.0.1",
    port: 1430,
    strictPort: true,
  },
});
