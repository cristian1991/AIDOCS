/**
 * S2 Playwright harness: the REAL CastleShell + the migrated pages (Now,
 * Messages, Shell Policy, and the bounded Memory / Code Graph pages) over MOCK-ONLY fixtures. Served only by
 * vite.config.e2e.ts (never part of the Tauri or web bundle). It never shows
 * or drives the real login: App.tsx and its auth wall are not mounted at all;
 * the transports are aliased to e2e/mocks/*.
 */
import React, { useEffect, useState } from "react";
import ReactDOM from "react-dom/client";
import "../src/styles.css";
import { CastleShell } from "../src/CastleShell";
import { CastleDropdown } from "../src/CastleDropdown";
import { LivePage } from "../src/LivePage";
import { OperatorMessagesPage } from "../src/OperatorMessagesPage";
import { ShellPolicyPage } from "../src/ShellPolicyPage";
import { MemoryPage } from "../src/MemoryPage";
import { CodeGraphPage } from "../src/CodeGraphPage";
import type { NavKey } from "../src/dashboardUtils";
import { initialRoute, routeFor, routeForHashChange } from "../src/routes";
import { saveGateConnection } from "../src/webmcpScope";
import { Box } from "../src/ui/primitives";
import { bashPolicy, liveSnapshot } from "./mocks/fixtures";

// A throwaway, per-load MOCK gate identity so the gate-backed Messages page
// takes its data path. The value is random and only ever reaches the mocked
// fetch (e2e/mocks/tauri-http.ts); it is not a credential for anything.
saveGateConnection({
  accessToken: `harness-${crypto.randomUUID()}`,
  email: "operator@example.test",
  scope: "harness",
  projects: [],
  expiresAt: Date.now() + 3_600_000,
});

function Harness() {
  // Mirrors App.tsx exactly: the same registry helpers for first render and
  // hashchange (malformed -> Now / keep page; empty -> Now).
  const [active, setActive] = useState<NavKey>(() => initialRoute(window.location.hash));
  const [layer, setLayer] = useState<"global" | "project" | "session">("project");
  const [open, setOpen] = useState<null | "project" | "session">(null);
  const [project, setProject] = useState("demo-project");
  const [session, setSession] = useState("s1");

  useEffect(() => {
    const onHash = () => {
      const key = routeForHashChange(window.location.hash);
      if (key) setActive(key);
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  let page: React.ReactNode;
  if (active === "overview") {
    page = <LivePage snapshot={liveSnapshot} onApproveEscalation={() => undefined} onDenyEscalation={() => undefined} onKillSwitch={() => undefined} />;
  } else if (active === "messages") {
    page = <OperatorMessagesPage projectId={project} sessionId={session} />;
  } else if (active === "shell_policy") {
    page = (
      <ShellPolicyPage
        policy={bashPolicy}
        activeLayer={layer}
        hasProject
        hasSession
        projectRoot={project}
        saving={null}
        onSetCommandState={async () => undefined}
        onLayerChange={setLayer}
      />
    );
  } else if (active === "memory") {
    page = <MemoryPage projectRoot={project} />;
  } else if (active === "code_graph") {
    page = <CodeGraphPage projectRoot={project} />;
  } else {
    page = (
      <div className="p-pad-3">
        <Box title={routeFor(active).label}>This page is not part of the S2 harness (migrated in a later slice).</Box>
      </div>
    );
  }

  return (
    <CastleShell
      active={active}
      onSelect={setActive}
      mcpConnected
      counts={{ pending_escalations: 1 }}
      version="harness @s2"
      projectLabel={project}
      sessionLabel={session}
      onCommandPalette={() => undefined}
      onRefresh={() => undefined}
      projectSelector={
        <CastleDropdown
          label="Project"
          value={project}
          options={[{ value: "demo-project", label: "demo-project" }, { value: "other-project", label: "other-project" }]}
          open={open === "project"}
          onToggle={() => setOpen((v) => (v === "project" ? null : "project"))}
          onSelect={(v) => {
            setProject(v);
            setOpen(null);
          }}
        />
      }
      sessionSelector={
        <CastleDropdown
          label="Session"
          accent
          value={session}
          options={[{ value: "s1", label: "s1 - Dashboard S2" }]}
          open={open === "session"}
          onToggle={() => setOpen((v) => (v === "session" ? null : "session"))}
          onSelect={(v) => {
            setSession(v);
            setOpen(null);
          }}
        />
      }
    >
      {page}
    </CastleShell>
  );
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <Harness />
  </React.StrictMode>,
);
