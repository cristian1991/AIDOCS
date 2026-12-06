/** @type {import('tailwindcss').Config} */
import { readFileSync } from "node:fs";

// ONE canonical token source: src/ui/tokens.json. tokens.css (the CSS
// variables) is generated from it (scripts/gen-tokens.mjs) and this config
// reads it directly, so the Tauri exe and the web bundle can never drift.
const tokens = JSON.parse(
  readFileSync(new URL("./src/ui/tokens.json", import.meta.url), "utf-8"),
);
const rgbVar = (name) => `rgb(var(--c-${name}) / <alpha-value>)`;
const castleColors = Object.fromEntries(
  Object.keys(tokens.color).map((name) => [name, rgbVar(name)]),
);
const sizeVars = Object.fromEntries(
  Object.keys(tokens.size).map((name) => [name, `var(--size-${name})`]),
);

export default {
  content: [
    "./index.html",
    "./src/**/*.{js,jsx,ts,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // Castle palette — semantic accents (allow=ok, deny=fail, warn,
        // info, flow=override, mute). Values live in tokens.json.
        castle: {
          ...castleColors,
          line: "var(--line)",
          "line-strong": "var(--line-strong)",
        },
      },
      borderRadius: {
        box: "var(--radius-box)",
        pill: "var(--radius-pill)",
      },
      minHeight: sizeVars,
      minWidth: sizeVars,
      height: sizeVars,
      width: sizeVars,
      spacing: {
        // #471 three-step spacing doctrine. The ONLY sanctioned padding steps
        // for shell/page chrome (plus gap-2/gap-3 for gaps):
        //   pad-1 = 0.5rem  — compact controls        (equals p-2)
        //   pad-2 = 0.75rem — pills / cells           (equals p-3)
        //   pad-3 = 1rem    — panels / page headers   (equals p-4)
        // Ad-hoc paddings outside this scale are legacy; migrate on touch.
        "pad-1": "0.5rem",
        "pad-2": "0.75rem",
        "pad-3": "1rem",
      },
      fontFamily: {
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
      letterSpacing: {
        // Engineer-aesthetic uppercase labels.
        widish: "0.06em",
        widest: "0.18em",
      },
      boxShadow: {
        "castle-glow": "0 0 28px rgba(52, 211, 153, 0.16)",
        "castle-warn": "0 0 28px rgba(251, 191, 36, 0.13)",
        "castle-info": "0 0 28px rgba(103, 232, 249, 0.14)",
      },
    },
  },
  plugins: [],
};
