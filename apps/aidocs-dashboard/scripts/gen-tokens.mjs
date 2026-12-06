#!/usr/bin/env node
/**
 * Design tokens: src/ui/tokens.json (canonical) -> src/ui/tokens.css (generated).
 *
 *   node scripts/gen-tokens.mjs           write tokens.css
 *   node scripts/gen-tokens.mjs --check   exit 1 if tokens.css is stale
 *
 * One source for both shells: the Tauri exe and the web bundle compile the
 * same src/, and tailwind.config.js reads tokens.json directly, so no token
 * is ever hand-copied between them.
 */
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { renderTokensCss } from "../src/ui/renderTokens.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const jsonPath = path.resolve(here, "..", "src", "ui", "tokens.json");
const cssPath = path.resolve(here, "..", "src", "ui", "tokens.css");

const expected = renderTokensCss(JSON.parse(readFileSync(jsonPath, "utf-8")));

if (process.argv.includes("--check")) {
  let actual = "";
  try {
    actual = readFileSync(cssPath, "utf-8").replace(/\r\n/g, "\n");
  } catch {
    actual = "";
  }
  if (actual !== expected) {
    console.error("tokens.css is stale: run `npm run tokens` and commit src/ui/tokens.css");
    process.exit(1);
  }
  console.log("tokens.css matches tokens.json");
} else {
  writeFileSync(cssPath, expected);
  console.log(`wrote ${path.relative(process.cwd(), cssPath)}`);
}
