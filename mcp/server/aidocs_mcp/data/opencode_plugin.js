const fs = require("node:fs/promises")
const fsSync = require("node:fs")
const path = require("node:path")
const childProcess = require("node:child_process")

// ── THE OPENCODE GATE'S EARLY RETURN (#674) ──────────────────────────────────
//
// SECOND COPY of the declaration in `core/plugins/aidocs.js:30`. Kept identical
// by a contract test, NOT by hand — they have drifted before (CHANGELOG.md:2746,
// "CRITICAL — apply_patch missing from OC plugin GUARDED_TOOLS").
//
// A tool absent from this set is NOT GATED AT ALL — `tool.execute.before`
// returns before any verdict, refusal or trace. Parity with the Claude Code
// declaration `claude_hooks_install.PRETOOLUSE_MATCHER_TOKENS` is asserted in
// mcp/tests/security/test_opencode_guarded_tools_drift_674.py, which NAMES that
// symbol rather than restating its value. Edit BOTH copies or the test fails.
const GUARDED_TOOLS = new Set([
  "read", "edit", "write", "glob", "grep", "bash", "task",
  // `agent`: subagent spawn. #674 — the 2026-07-09 "agents cheat" bypass shape.
  "agent",
  "multiedit", "patch", "apply_patch", "search", "listdir",
  // `skill`: 2026-07-30 skill-surface redirect. Read-path only.
  "skill",
  "notebookedit", "webfetch",
  // `schedulewakeup`: the force-wakeup guard's own stamp path.
  "schedulewakeup",
  // Shell-equivalent host tools (#68) — `bash` alone is not the shell surface.
  "powershell", "pwsh", "cmd", "wsl", "monitor",
])

// `mcp__.*` is a REGEX on the Claude Code side and `Set.has()` is exact-match,
// so AIDOCS's own MCP tool surface is carried across as a PREFIX rule.
const GUARDED_TOOL_PREFIXES = ["mcp__"]

// Alias normalization, mirroring `canonicalToolName` in core/plugins/aidocs.js:
// hosts spell the same tool several ways and an unnormalized name misses the
// exact-match Set — which is exactly how `apply_patch` went ungated before.
const _TOOL_NAME_ALIASES = new Map([
  ["applypatch", "apply_patch"],
  ["apply-patch", "apply_patch"],
  ["multi_edit", "multiedit"],
  ["multi-edit", "multiedit"],
  ["list_dir", "listdir"],
  ["list-dir", "listdir"],
])

function canonicalToolName(tool) {
  const raw = String(tool || "").trim().toLowerCase()
  if (!raw) return ""
  return _TOOL_NAME_ALIASES.get(raw) || raw
}

function isGuardedTool(normalizedTool) {
  if (GUARDED_TOOLS.has(normalizedTool)) return true
  return GUARDED_TOOL_PREFIXES.some((p) => normalizedTool.startsWith(p))
}

// The ONE session every message of an experimental.chat.messages.transform
// call belongs to (r0b2 fcf986f1-606). Upstream passes that hook input {} --
// the session lives only on output.messages[*].info.sessionID. "" unless every
// message names the same non-empty session: a mixed or partly-unattributed
// batch has no single scope, and the caller must not guess one.
function sessionIdFromTransformMessages(messages) {
  if (!Array.isArray(messages) || messages.length === 0) return ""
  let sid = ""
  for (const m of messages) {
    const info = m && typeof m === "object" ? m.info : undefined
    const s = info && typeof info.sessionID === "string" ? info.sessionID.trim() : ""
    if (!s) return ""
    if (!sid) sid = s
    else if (s !== sid) return ""
  }
  return sid
}

const COMMANDS_DIR = path.join(__dirname, "..", ".commands")

let _cachedActionTokens = null
let _pluginConfig = null
let _pluginConfigHasProject = false
let _runtimeHostStateCache = new Map()

const HOST_STATE_SUCCESS_TTL_MS = 3000
const HOST_STATE_FAILURE_TTL_MS = 15000
const MESSAGE_DIRECTIVE_ACTIONS = new Set(["edit", "write_memory", "task_begin", "task_update", "task_complete"])

// Big-boss sqlite reader (Beat 3). Dual-runtime: bun:sqlite in
// production (OpenCode runs under Bun), node:sqlite in dev/tests.
// Both are stdlib, zero install, zero npm deps.
let _aidocsDbFactory = null
function _aidocsLoadSqlite() {
  if (_aidocsDbFactory) return _aidocsDbFactory
  if (typeof Bun !== "undefined") {
    const { Database } = require("bun:sqlite")
    _aidocsDbFactory = (file) => new Database(file, { readonly: true })
    return _aidocsDbFactory
  }
  try {
    const { DatabaseSync } = require("node:sqlite")
    _aidocsDbFactory = (file) => new DatabaseSync(file, { readOnly: true })
    return _aidocsDbFactory
  } catch (err) {
    // Runtime too old — surface a clear remediation; prod runs Bun so
    // dev is the only place this branch fires.
    const e = new Error(
      "AIDOCS plugin requires Bun (production) or Node >= 22.5 (dev). " +
      "node:sqlite is missing on this runtime. Original error: " + err.message
    )
    e.code = "AIDOCS_SQLITE_UNAVAILABLE"
    throw e
  }
}

function _aidocsReadWorkflowActions(projectRoot) {
  const dbPath = path.join(projectRoot, ".MEMORY", ".index", "aidocs.sqlite3")
  if (!fsSync.existsSync(dbPath)) return null
  try {
    const makeDb = _aidocsLoadSqlite()
    const db = makeDb(dbPath)
    try {
      const row = db.prepare(
        "SELECT payload FROM workflow_actions WHERE id = 1"
      ).get()
      if (!row) return null
      try { return JSON.parse(row.payload || "{}") } catch { return null }
    } finally {
      db.close()
    }
  } catch (err) {
    if (err && typeof err.message === "string" && err.message.includes("no such table")) {
      return null
    }
    throw err
  }
}

function _aidocsReadQueryGate(projectRoot, sessionId) {
  if (!sessionId) return null
  const dbPath = path.join(projectRoot, ".MEMORY", ".index", "aidocs.sqlite3")
  if (!fsSync.existsSync(dbPath)) return null
  try {
    const makeDb = _aidocsLoadSqlite()
    const db = makeDb(dbPath)
    try {
      const row = db.prepare(
        "SELECT last_tool, known_exact_paths, current_lane_id, " +
        "lane_exact_paths, lane_allowed_tools, lane_extra_tools, " +
        "lane_raw_tools_granted, user_intent_tools, " +
        "user_intent_bash_subcommands, turn_edited_files, updated_at " +
        "FROM session_query_gate WHERE session_id = ?"
      ).get(sessionId)
      if (!row) return null
      // Decode JSON-encoded TEXT columns into native JS so downstream
      // grant checks see the same shape the legacy JSON used to give.
      const parseList = (s) => { try { return JSON.parse(s || "[]") } catch { return [] } }
      const parseObj = (s) => { try { return JSON.parse(s || "{}") } catch { return {} } }
      return {
        last_tool: row.last_tool,
        known_exact_paths: parseList(row.known_exact_paths),
        current_lane_id: row.current_lane_id,
        lane_exact_paths: parseList(row.lane_exact_paths),
        lane_allowed_tools: parseList(row.lane_allowed_tools),
        lane_extra_tools: parseList(row.lane_extra_tools),
        lane_raw_tools_granted: parseObj(row.lane_raw_tools_granted),
        user_intent_tools: parseList(row.user_intent_tools),
        user_intent_bash_subcommands: parseList(row.user_intent_bash_subcommands),
        turn_edited_files: parseList(row.turn_edited_files),
        updated_at: row.updated_at,
      }
    } finally {
      db.close()
    }
  } catch (err) {
    if (err && typeof err.message === "string" && err.message.includes("no such table")) {
      return null
    }
    throw err
  }
}

function _aidocsReadManagedMode(projectRoot) {
  const dbPath = path.join(projectRoot, ".MEMORY", ".index", "aidocs.sqlite3")
  if (!fsSync.existsSync(dbPath)) return null
  try {
    const makeDb = _aidocsLoadSqlite()
    const db = makeDb(dbPath)
    try {
      const row = db.prepare(
        "SELECT active, session_id, activated_at, last_updated, source " +
        "FROM aidocs_managed WHERE id = 1"
      ).get()
      if (!row) return null
      return {
        active: row.active === 1,
        session_id: row.session_id || null,
        activated_at: row.activated_at || null,
        last_updated: row.last_updated || null,
        source: row.source || null,
      }
    } finally {
      db.close()
    }
  } catch (err) {
    // Table missing (store not yet initialized) means managed mode is
    // off — same outcome as "no row." Don't surface sqlite errors to
    // callers that only care about the simple yes/no question.
    if (err && typeof err.message === "string" && err.message.includes("no such table")) {
      return null
    }
    throw err
  }
}

function _aidocsReadResolvedConfig(projectRoot) {
  const dbPath = path.join(projectRoot, ".MEMORY", ".index", "aidocs.sqlite3")
  if (!fsSync.existsSync(dbPath)) return null
  try {
    const makeDb = _aidocsLoadSqlite()
    const db = makeDb(dbPath)
    try {
      const row = db.prepare(
        "SELECT resolved_json, layers_json, active_layers_json, last_updated " +
        "FROM resolved_config WHERE id = 1"
      ).get()
      if (!row) return null
      const safeParse = (s, fb) => { try { return JSON.parse(s || "") } catch { return fb } }
      return {
        resolved: safeParse(row.resolved_json, {}),
        layers: safeParse(row.layers_json, {}),
        active_layers: safeParse(row.active_layers_json, []),
        last_updated: row.last_updated || null,
      }
    } finally {
      db.close()
    }
  } catch (err) {
    if (err && typeof err.message === "string" && err.message.includes("no such table")) {
      return null
    }
    throw err
  }
}

function pluginDebugLog(projectRoot, message, extra = null) {
  try {
    const root = projectRoot || process.env.AIDOCS_PATH || process.cwd()
    const runtimeDir = path.join(root, ".MEMORY", ".runtime")
    fsSync.mkdirSync(runtimeDir, { recursive: true })
    const logPath = path.join(runtimeDir, "opencode-plugin-debug.log")
    const payload = extra ? ` ${JSON.stringify(extra)}` : ""
    fsSync.appendFileSync(logPath, `${new Date().toISOString()} ${message}${payload}\n`)
  } catch {
    // ignore logging failures
  }
}

function aidocsMemoryConfigPath(projectRoot, fileName) {
  return path.join(projectRoot, ".MEMORY", "config", fileName)
}

function loadResolvedConfig(projectRoot) {
  if (!projectRoot) return null
  // Migrated 2026-04-20 from .MEMORY/config/resolved-config.json —
  // the merged config snapshot now lives in aidocs.sqlite3.resolved_config.
  // Sqlite is already open for managed-mode + query-gate reads, so one
  // file per event covers everything and dashboard/TOML edits surface
  // without a JSON cache-rewrite dance.
  try {
    const snapshot = _aidocsReadResolvedConfig(projectRoot)
    if (snapshot && snapshot.resolved) {
      return snapshot.resolved
    }
  } catch {
    // sqlite not yet initialized or locked — fall through to null.
  }
  return null
}

function loadPluginConfig(projectRoot) {
  // Re-resolve when a projectRoot becomes available after an earlier no-project call,
  // because resolved-config.json lives under the project and wasn't reachable before.
  if (_pluginConfig && (!projectRoot || _pluginConfigHasProject)) {
    return _pluginConfig
  }
  const defaults = {
    inject_message_directives: true,
    directive_style: "short",
    disregard_compaction: false,
    startup_context_once: true,
  }

  const resolved = loadResolvedConfig(projectRoot)
  if (resolved) {
    const agent = resolved.agent || {}
    _pluginConfig = {
      ...defaults,
      inject_message_directives: agent.inject_message_directives ?? defaults.inject_message_directives,
      directive_style: agent.directive_style ?? defaults.directive_style,
    }
    _pluginConfigHasProject = !!projectRoot
    return _pluginConfig
  }

  const candidates = [
    path.join(__dirname, "aidocs-plugin.json"),
    path.join(__dirname, "..", "..", "aidocs-plugin.json"),
  ]
  const aidocsPath = process.env.AIDOCS_PATH
  if (aidocsPath) {
    candidates.push(path.join(aidocsPath, "aidocs-plugin.json"))
  }
  for (const candidate of candidates) {
    try {
      if (fsSync.existsSync(candidate)) {
        const raw = JSON.parse(fsSync.readFileSync(candidate, "utf8"))
        _pluginConfig = { ...defaults, ...raw }
        _pluginConfigHasProject = !!projectRoot
        return _pluginConfig
      }
    } catch {
      // ignore
    }
  }
  _pluginConfig = defaults
  _pluginConfigHasProject = !!projectRoot
  return _pluginConfig
}

function readAidocsSourceRoot() {
  const agentsPath = path.join(__dirname, "..", "AGENTS.md")
  try {
    const text = fsSync.readFileSync(agentsPath, "utf8")
    const match = text.match(/^AIDOCS source:\s*(.+)$/m)
    return match ? match[1].trim() : ""
  } catch {
    return ""
  }
}

// THE runtime-root verification every candidate passes: <root> carries the
// AIDOCS runtime package that host_state and the bridge import from.
function isAidocsRuntimeRoot(candidate) {
  try {
    return Boolean(candidate)
      && fsSync.existsSync(path.join(String(candidate), "mcp", "server", "aidocs_mcp", "runtime_service.py"))
  } catch {
    return false
  }
}

// The CANONICAL CHECKOUT LAYOUT, and only that (Argus on 2c5d55c3b): this file
// loaded in place at exactly <root>/mcp/server/aidocs_mcp/data/opencode_plugin.js
// with <root> a verified runtime root. An INSTALLED copy sits anywhere else; a
// runtime marker in one of its ancestors proves nothing, so it never takes this
// and keeps the documented no-runtime answer.
const CHECKOUT_LAYOUT_SEGMENTS = ["mcp", "server", "aidocs_mcp", "data", "opencode_plugin.js"]

function checkoutLayoutRuntimeRoot(pluginFile = __filename) {
  const resolved = path.resolve(String(pluginFile || ""))
  const root = path.resolve(path.dirname(resolved), "..", "..", "..", "..")
  if (resolved !== path.join(root, ...CHECKOUT_LAYOUT_SEGMENTS)) {
    return ""
  }
  return isAidocsRuntimeRoot(root) ? root : ""
}

function resolveAidocsRuntimeSourceRoot() {
  const candidates = []
  const aidocsPath = process.env.AIDOCS_PATH
  if (aidocsPath) {
    candidates.push(aidocsPath)
  }
  const sourceRoot = readAidocsSourceRoot()
  if (sourceRoot) {
    candidates.push(sourceRoot)
  }
  // No `../..` candidate (Argus round 2 on 2d0baf2a6). It served the old
  // core/plugins/ layout, which no supported reader of THIS file uses: setup
  // installs it alone as ~/.config/opencode/plugins/aidocs.js, and in place it
  // lives at mcp/server/aidocs_mcp/data/. From either, `../..` names no runtime;
  // it only let a marker in an installed copy's ancestor be adopted.
  for (const candidate of candidates) {
    if (isAidocsRuntimeRoot(candidate)) {
      return candidate
    }
  }
  // Last, and only for the in-place checkout this file is part of: with no
  // explicit source config (the Linux deploy gate has no AIDOCS_PATH) the
  // runtime used to be unresolvable, host_state failed, and the window read
  // as unbound.
  return checkoutLayoutRuntimeRoot()
}

// EVERY Python spawn in this file passes windowsHide: true. python.exe is a
// console program: spawned from a process with no console of its own (the
// OpenCode V2 desktop/server process), Windows gives each child a NEW, VISIBLE
// console window unless the spawn asks it not to. Node's default is false.
// tests/host/test_opencode_plugin_spawns_hidden.py pins every call site.
function runPythonJson(projectRoot, args) {
  const pythonBin = resolvePythonBin()
  const sourceRoot = resolveAidocsRuntimeSourceRoot()
  const pythonPath = process.env.AIDOCS_MCP_PATH || (sourceRoot ? path.join(sourceRoot, "mcp", "server") : "")
  try {
    const result = childProcess.spawnSync(pythonBin, args, {
      encoding: "utf8",
        windowsHide: true,
      cwd: String(projectRoot),
      env: {
        ...process.env,
        PYTHONPATH: mergePythonPath(process.env.PYTHONPATH, pythonPath),
      },
      timeout: 5000,
    })
    if (result.status === 0 && result.stdout) {
      return JSON.parse(result.stdout.trim())
    }
  } catch {
    // Python call failed — return null
  }
  return null
}

// SECOND COPY of core/plugins/lib/python.js:resolvePythonBin — kept identical
// by the plugin-parity contract test, not by hand.
//
// The interpreter AIDOCS owns, preferred over a bare `python` from PATH because
// PATH is not a contract (measured 2026-08-14: bare `python` resolved to a
// uv-managed CPython whose `_sqlite3` DLL would not load, every bridge call
// returned null, and the plugin silently lost ALL AIDOCS state).
//
// #1202: "the interpreter AIDOCS owns" is the CURRENT runtime GENERATION's,
// read from runtime/current.json at call time. This used to be the legacy
// ~/.aidocs/runtime venv, which kept serving this bridge a package dated
// 2026-09-28 for a month after generations replaced it — the OpenCode #1192
// identity fix never ran here because of it. A missing or broken pointer is
// announced on stderr and NEVER falls back to that tree. The id shape is
// runtime_generations.CURRENT_GENERATION_ID_PATTERN, held in lockstep by
// tests/host/test_launchers_current_generation_1202.py.
const CURRENT_GENERATION_ID = /^gen-[0-9]{8}T[0-9]{6}Z-[0-9a-f]+$/
let _generationFaultAnnounced = false
function announceGenerationFault(why) {
  if (_generationFaultAnnounced) return
  _generationFaultAnnounced = true
  try {
    console.error(
      `[aidocs] no current AIDOCS runtime generation (${why}); the legacy venv is never used. ` +
      "Run `aidocs runtime --fix`, or set AIDOCS_PYTHON.",
    )
  } catch { /* never let diagnostics break the host */ }
}

function resolveCurrentGenerationPython() {
  const home = process.env.USERPROFILE || process.env.HOME || ""
  const runtimeRoot = process.env.AIDOCS_RUNTIME_ROOT || (home ? path.join(home, ".aidocs", "runtime") : "")
  if (!runtimeRoot) return ""
  const pointer = path.join(runtimeRoot, "current.json")
  let raw
  try {
    raw = fsSync.readFileSync(pointer, "utf8")
  } catch {
    announceGenerationFault(`no activation pointer at ${pointer}`)
    return ""
  }
  let gid
  try {
    gid = JSON.parse(raw).generation_id
  } catch {
    gid = undefined
  }
  if (typeof gid !== "string" || !CURRENT_GENERATION_ID.test(gid)) {
    announceGenerationFault(`activation pointer ${pointer} is malformed or names an invalid generation id`)
    return ""
  }
  const gen = path.join(runtimeRoot, "generations", gid)
  try {
    if (!fsSync.existsSync(path.join(gen, "generation.complete.json"))) {
      announceGenerationFault(`generation ${gid} is not on disk or was never sealed`)
      return ""
    }
  } catch {
    return ""
  }
  const venv = path.join(gen, "venv")
  const candidates = process.platform === "win32"
    ? [path.join(venv, "Scripts", "python.exe")]
    : [path.join(venv, "bin", "python3"), path.join(venv, "bin", "python")]
  for (const candidate of candidates) {
    try {
      if (fsSync.existsSync(candidate)) return candidate
    } catch { /* unreadable candidate is simply not a candidate */ }
  }
  announceGenerationFault(`generation ${gid} has no python`)
  return ""
}

function resolvePythonBin() {
  // AIDOCS_PYTHON is the explicit operator override and always wins. Otherwise
  // the CURRENT sealed runtime generation (#1202), or NOTHING: "" makes every
  // caller's spawn fail into its own unreachable path (a deny on fail-closed
  // events), and resolveCurrentGenerationPython has already announced why.
  // There is deliberately no PYTHON-env or bare-PATH fallback: an ambient
  // python can import a stale aidocs_mcp, which is the #1202 defect itself.
  return process.env.AIDOCS_PYTHON || resolveCurrentGenerationPython() || ""
}

// A bridge that fails silently is indistinguishable from a project with no
// AIDOCS state, which is how the interpreter fault above stayed invisible.
// Announce the FIRST failure per process on stderr; never repeat, never throw.
let _bridgeFaultAnnounced = false
function announceBridgeFault(pythonBin, detail) {
  if (_bridgeFaultAnnounced) return
  _bridgeFaultAnnounced = true
  try {
    console.error(
      `[aidocs] python bridge unavailable via ${pythonBin || "python"} — ` +
      `AIDOCS state is degraded for this session. ` +
      `Set AIDOCS_PYTHON to a working interpreter. Detail: ${String(detail || "").slice(0, 400)}`,
    )
  } catch { /* never let diagnostics break the host */ }
}

// Host-agnostic services bridge. The Python CLI in
// aidocs_mcp.host_adapter_cli accepts JSON on stdin and returns
// JSON on stdout. This single helper replaces every inline gate
// re-implementation in this plugin — pretool, posttool, prompt,
// session_start, compact each route through one Python service call.
// Cross-host parity contract: Claude Code, OpenCode, OpenAI Agents,
// future Codex adapters all consume the SAME service surface.
//
// Failure policy: security-relevant events (pretool) fail CLOSED —
// if the CLI is unreachable, errors out, or returns no parseable
// stdout, the helper returns verdict="deny". Non-security events
// fail open with verdict="continue". This mirrors the Python-side
// FAIL_CLOSED_EVENTS doctrine and matches /goal §"fail closed where
// security decisions are undecided."

// Typed event-kind constants. Adapters MUST reference HostEvent.*
// rather than pass raw strings, so a typo can't silently downgrade
// a pretool gate to a continue-on-unknown response on the CLI side.
// Mirror of EVENT_* constants in aidocs_mcp.host_adapter_cli.
const HostEvent = Object.freeze({
  PRETOOL: "pretool",
  POSTTOOL: "posttool",
  PROMPT_MUTATE: "prompt_mutate",
  SESSION_START: "session_start",
  COMPACT: "compact",
  OC_CHAT_MESSAGE: "oc_chat_message",
  OC_MESSAGE_TRANSFORM: "oc_message_transform",
})

const FAIL_CLOSED_EVENTS = new Set([HostEvent.PRETOOL])

// This adapter IS OpenCode, and says so on EVERY event, exactly once, here.
// host_adapter_cli.main stamps the request identity with the payload's
// host_kind and reads an absent one as "unknown": an unknown host gets no
// attested native-tool lease and disagrees with every OpenCode-specific path.
// Four events used to omit it (identity recut #1121, r0b1 b6fcd9cb-bfa), so
// no call site may state it any more; the wrapper does.
const OPENCODE_HOST_KIND = "opencode"

function withOpenCodeHostKind(payload) {
  return { ...(payload || {}), host_kind: OPENCODE_HOST_KIND }
}

// ─── THE WARM BRIDGE (fix/opencode-v2-plugin, phase 2) ──────────────────────
// Every hook used to cold-start `python -m aidocs_mcp.host_adapter_cli`: a new
// interpreter plus the whole AIDOCS import, synchronously, per prompt, model
// request and tool call. Claude Code avoids that through the watchdog's hook
// broker. The broker cannot serve this plugin as it stands: it evaluates Claude
// Code hook payloads only, and its client must prove custody of the broker
// registration with a Windows DACL read that Node cannot do without spawning a
// process (see aidocs_mcp/host_adapter_worker.py for the file:line detail).
//
// So the plugin keeps ONE resident worker per project root:
// `python -m aidocs_mcp.host_adapter_worker`, spawned hidden by this process,
// which answers every event in-process through the SAME evaluate_event the cold
// CLI runs. There is no rendezvous to trust: this process holds both ends of
// the worker's pipes, and the interpreter is the one the cold path would run
// (resolvePythonBin, same PYTHONPATH).
//
// FAILURE SEMANTICS, identical to the cold path:
//   * not dispatched (worker unavailable, in backoff, not ready, or it
//     REFUSED the request before evaluating it, e.g. stale code): the event
//     goes to the cold CLI, hidden, as before;
//   * dispatched and then lost (timeout, worker died, reply too large): the
//     event's unreachable envelope, deny for pretool and continue otherwise,
//     exactly what a cold-spawn timeout returns. It is NEVER evaluated a
//     second time on the cold path: a posttool may already have taken its
//     one-shot admission row in the worker (#1217's rule).
// A worker that fails is not respawned in a loop: consecutive failures back
// off (1 s, 5 s, 30 s, 60 s) and the cold path serves meanwhile.
//
// AIDOCS_OPENCODE_WARM_BRIDGE=0 turns the worker off (cold path only). Under
// NODE_ENV=test it is OFF unless AIDOCS_OPENCODE_WARM_BRIDGE=1, because the
// plugin tests stub spawnSync and must never reach a real interpreter.
const WARM_BRIDGE_PROTOCOL = 1
const WARM_BRIDGE_BACKOFF_MS = [1000, 5000, 30000, 60000]
const WARM_BRIDGE_READY_TIMEOUT_MS = 15000
const WARM_BRIDGE_MAX_LINE_BYTES = 4 * 1024 * 1024
const HOST_ADAPTER_TIMEOUT_MS = (() => {
  const n = Number(process.env.AIDOCS_OPENCODE_BRIDGE_TIMEOUT_MS)
  return Number.isFinite(n) && n > 0 ? n : 10000
})()
const _warmBridges = new Map()

function warmBridgeEnabled() {
  const flag = String(process.env.AIDOCS_OPENCODE_WARM_BRIDGE || "").trim()
  if (flag === "0") return false
  if (flag === "1") return true
  return !(typeof process !== "undefined" && process.env.NODE_ENV === "test")
}

function _warmBridgeFail(bridge, why) {
  bridge.failures += 1
  const step = WARM_BRIDGE_BACKOFF_MS[Math.min(bridge.failures - 1, WARM_BRIDGE_BACKOFF_MS.length - 1)]
  bridge.retryAt = Date.now() + step
  _warmBridgeKill(bridge, why)
}

function _warmBridgeKill(bridge, why) {
  const proc = bridge.proc
  bridge.proc = null
  bridge.ready = null
  bridge.lastError = String(why || "")
  for (const [, pending] of bridge.pending) {
    clearTimeout(pending.timer)
    pending.resolve({ status: "dispatched_failed", why: String(why || "worker gone") })
  }
  bridge.pending.clear()
  if (proc) {
    try { proc.kill() } catch { /* already gone */ }
  }
}

function _warmBridgeOnLine(bridge, line) {
  let msg
  try { msg = JSON.parse(line) } catch { return }
  if (!msg || typeof msg !== "object" || msg.v !== WARM_BRIDGE_PROTOCOL) return
  if (msg.ready === true) {
    if (bridge.onReady) bridge.onReady(true)
    return
  }
  // Only an id THIS process issued, still pending, is ever answered.
  const pending = bridge.pending.get(msg.id)
  if (!pending) return
  bridge.pending.delete(msg.id)
  clearTimeout(pending.timer)
  if (typeof msg.refused === "string") {
    pending.resolve({ status: "refused", why: msg.refused })
    // The worker exits on stale code; a fresh one is started after the first
    // backoff step, so a fingerprint that keeps moving cannot respawn per call.
    if (msg.refused === "stale_code") _warmBridgeFail(bridge, "stale_code")
    return
  }
  if (!Object.prototype.hasOwnProperty.call(msg, "result")) {
    pending.resolve({ status: "dispatched_failed", why: "reply without result" })
    return
  }
  bridge.failures = 0
  pending.resolve({ status: "answered", result: msg.result })
}

function _warmBridgeStart(bridge) {
  const pythonBin = bridge.pythonBin
  const sourceRoot = resolveAidocsRuntimeSourceRoot()
  const pythonPath = process.env.AIDOCS_MCP_PATH || (sourceRoot ? path.join(sourceRoot, "mcp", "server") : "")
  let proc
  try {
    proc = childProcess.spawn(
      pythonBin,
      ["-m", "aidocs_mcp.host_adapter_worker"],
      {
        windowsHide: true,
        cwd: String(bridge.projectRoot),
        env: {
          ...process.env,
          PYTHONPATH: mergePythonPath(process.env.PYTHONPATH, pythonPath),
        },
        stdio: ["pipe", "pipe", "ignore"],
      },
    )
  } catch (err) {
    _warmBridgeFail(bridge, `spawn failed: ${String((err && err.message) || err)}`)
    return
  }
  bridge.proc = proc
  bridge.ready = new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), WARM_BRIDGE_READY_TIMEOUT_MS)
    bridge.onReady = (value) => { clearTimeout(timer); resolve(value) }
  })
  // FRAMING IS BYTES (Argus B1 on 606de236e). The cap is a UTF-8 BYTE limit,
  // enforced on EVERY complete frame BEFORE it is decoded, parsed or allowed
  // to resolve anything, and on the incomplete carry. (It used to be checked
  // only on the carry, after complete lines had already been handled, and in
  // UTF-16 code units, so one complete oversize reply, or multibyte text under
  // the cap in code units, was accepted as a verdict.) A breach fails every
  // pending DISPATCHED event with the unreachable envelope (pretool denies),
  // never a cold replay, and the worker is treated as broken (backoff).
  let carry = []
  let carryBytes = 0
  const breach = () => _warmBridgeFail(bridge, "oversize reply")
  proc.stdout.on("data", (chunk) => {
    if (bridge.proc !== proc) return
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8")
    let start = 0
    let nl
    while ((nl = bytes.indexOf(0x0a, start)) >= 0) {
      const piece = bytes.subarray(start, nl)
      const frameBytes = carryBytes + piece.length
      if (frameBytes > WARM_BRIDGE_MAX_LINE_BYTES) return breach()
      const frame = carryBytes ? Buffer.concat([...carry, piece], frameBytes) : piece
      carry = []
      carryBytes = 0
      start = nl + 1
      const line = frame.toString("utf8")
      if (line.trim()) _warmBridgeOnLine(bridge, line)
      if (bridge.proc !== proc) return
    }
    if (start < bytes.length) {
      const rest = bytes.subarray(start)
      carry.push(rest)
      carryBytes += rest.length
      if (carryBytes > WARM_BRIDGE_MAX_LINE_BYTES) return breach()
    }
  })
  const gone = (why) => {
    if (bridge.proc !== proc) return
    if (bridge.onReady) bridge.onReady(false)
    _warmBridgeFail(bridge, why)
  }
  proc.on("error", (err) => gone(`worker error: ${String((err && err.message) || err)}`))
  proc.on("exit", (code) => gone(`worker exited (${code})`))
  proc.stdin.on("error", () => gone("worker stdin closed"))
  // The worker must never keep OpenCode alive on exit.
  try { proc.unref() } catch { /* best effort */ }
  try { proc.stdout.unref && proc.stdout.unref() } catch { /* best effort */ }
  try { proc.stdin.unref && proc.stdin.unref() } catch { /* best effort */ }
}

// Resolves { status: "answered", result } | { status: "refused" | "not_dispatched"
// | "dispatched_failed", why }. Never rejects.
async function callViaWarmBridge(projectRoot, eventKind, payload, timeoutMs) {
  const pythonBin = resolvePythonBin()
  if (!pythonBin) return { status: "not_dispatched", why: "no interpreter" }
  const key = String(projectRoot)
  let bridge = _warmBridges.get(key)
  if (!bridge) {
    bridge = { projectRoot: key, pythonBin, proc: null, ready: null, onReady: null,
      pending: new Map(), nextId: 1, failures: 0, retryAt: 0, lastError: "" }
    _warmBridges.set(key, bridge)
  }
  // #1202: a new runtime generation is a new interpreter; never keep
  // answering from the old one.
  if (bridge.pythonBin !== pythonBin) {
    _warmBridgeKill(bridge, "runtime generation changed")
    bridge.pythonBin = pythonBin
    bridge.failures = 0
    bridge.retryAt = 0
  }
  if (!bridge.proc) {
    if (Date.now() < bridge.retryAt) return { status: "not_dispatched", why: "backoff" }
    _warmBridgeStart(bridge)
    if (!bridge.proc) return { status: "not_dispatched", why: bridge.lastError || "spawn failed" }
  }
  const proc = bridge.proc
  const ready = await bridge.ready
  if (!ready || bridge.proc !== proc) {
    if (bridge.proc === proc) _warmBridgeFail(bridge, "worker not ready")
    return { status: "not_dispatched", why: "worker not ready" }
  }
  const id = bridge.nextId++
  return await new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (!bridge.pending.has(id)) return
      bridge.pending.delete(id)
      resolve({ status: "dispatched_failed", why: "timed out" })
      // A worker that overran is busy or stuck; replace it.
      if (bridge.proc === proc) _warmBridgeFail(bridge, "request timed out")
    }, timeoutMs)
    bridge.pending.set(id, { resolve, timer })
    try {
      proc.stdin.write(JSON.stringify({ v: WARM_BRIDGE_PROTOCOL, id, event_kind: eventKind, payload }) + "\n")
    } catch (err) {
      // The write itself failed: whether any byte reached the worker is
      // unknown, so this counts as dispatched (never re-evaluated cold).
      bridge.pending.delete(id)
      clearTimeout(timer)
      resolve({ status: "dispatched_failed", why: "write failed" })
      if (bridge.proc === proc) _warmBridgeFail(bridge, "write failed")
    }
  })
}

function stopWarmBridges() {
  for (const [, bridge] of _warmBridges) _warmBridgeKill(bridge, "plugin unloaded")
  _warmBridges.clear()
}

if (typeof process !== "undefined" && typeof process.once === "function") {
  process.once("exit", () => { try { stopWarmBridges() } catch { /* exiting */ } })
}

// THE BRIDGE ENVELOPE (Argus B2 on 606de236e). Every request either transport
// sends carries the project root THIS plugin instance is loaded for: the same
// root it uses as the child's cwd. Four hooks (oc_chat_message,
// oc_message_transform, compact, posttool) never put it in their payload,
// and the Python handlers read payload["project_root"], so all four failed
// with KeyError and degraded to continue. Added here, once, so no call site
// can drop it again.
//
// PRECEDENCE: the plugin-attested root WINS. A payload that names a different
// root is overwritten and the conflict is logged; it is never trusted
// silently, because a hook payload is assembled from host data and the root
// is the plugin's own measurement. An empty attested root (no project) leaves
// the payload as it is.
function bridgeEnvelope(projectRoot, payload) {
  const body = withOpenCodeHostKind(payload)
  const attested = String(projectRoot || "").trim()
  if (!attested) return body
  const claimed = typeof body.project_root === "string" ? body.project_root.trim() : ""
  if (claimed && claimed !== attested) {
    try {
      pluginDebugLog(attested, "bridge.project_root.overridden", { claimed: claimed.slice(0, 300) })
    } catch { /* logging never breaks a hook */ }
  }
  body.project_root = attested
  return body
}

// ASYNC SIGNATURE (fix/opencode-v2-plugin): callers await it. The warm bridge
// answers without blocking OpenCode; the cold CLI below is the fallback for an
// event the worker provably never evaluated. Verdict semantics are unchanged.
async function callHostAdapterService(projectRoot, eventKind, payload) {
  const failClosed = FAIL_CLOSED_EVENTS.has(String(eventKind))
  const fallbackVerdict = failClosed ? "deny" : "continue"
  const unreachableEnvelope = {
    verdict: fallbackVerdict,
    reason: "host_adapter_cli_unreachable",
    error: "host_adapter_cli_unreachable",
  }
  const envelope = bridgeEnvelope(projectRoot, payload)
  if (warmBridgeEnabled()) {
    const warm = await callViaWarmBridge(
      projectRoot, String(eventKind), envelope, HOST_ADAPTER_TIMEOUT_MS,
    )
    if (warm.status === "answered") return warm.result
    if (warm.status === "dispatched_failed") return unreachableEnvelope
    // refused / not_dispatched: never evaluated, so the cold path decides.
  }
  const pythonBin = resolvePythonBin()
  const sourceRoot = resolveAidocsRuntimeSourceRoot()
  const pythonPath = process.env.AIDOCS_MCP_PATH || (sourceRoot ? path.join(sourceRoot, "mcp", "server") : "")
  try {
    const result = childProcess.spawnSync(
      pythonBin,
      ["-m", "aidocs_mcp.host_adapter_cli", String(eventKind)],
      {
        encoding: "utf8",
        windowsHide: true,
        cwd: String(projectRoot),
        input: JSON.stringify(envelope),
        env: {
          ...process.env,
          PYTHONPATH: mergePythonPath(process.env.PYTHONPATH, pythonPath),
        },
        timeout: HOST_ADAPTER_TIMEOUT_MS,
      },
    )
    // Try to parse stdout regardless of status code — the CLI emits
    // JSON on every code path including errors. Status 0 with parseable
    // JSON is the happy path; status non-zero with parseable JSON gives
    // us the CLI's own fail-closed/open verdict.
    if (result.stdout && result.stdout.trim()) {
      try {
        return JSON.parse(result.stdout.trim())
      } catch {
        // stdout was not JSON — fall through to the unreachable envelope
      }
    }
  } catch {
    // Python call failed entirely (timeout, spawn error, etc.)
  }
  return unreachableEnvelope
}

function mergePythonPath(existing, extraPath) {
  if (!extraPath) {
    return existing || ""
  }
  if (!existing) {
    return extraPath
  }
  return `${extraPath}${path.delimiter}${existing}`
}

function summarizeExecutionValue(value, maxLength = 500) {
  if (value === undefined || value === null) {
    return null
  }
  let text = null
  if (typeof value === "string") {
    text = value
  } else {
    try {
      text = JSON.stringify(value)
    } catch {
      text = String(value)
    }
  }
  if (!text) {
    return null
  }
  return text.length > maxLength ? `${text.slice(0, maxLength)}...` : text
}

function recordNativeToolUse(projectRoot, sessionID, toolName, args, outputValue) {
  if (!projectRoot || !sessionID || !toolName) {
    return false
  }
  const sourceRoot = resolveAidocsRuntimeSourceRoot()
  if (!sourceRoot) {
    return false
  }
  const pythonBin = resolvePythonBin()
  const pythonPath = path.join(sourceRoot, "mcp", "server")
  const script = [
    "import json, sys",
    "from pathlib import Path",
    "from aidocs_mcp.execution_index_store import ExecutionIndexStore",
    "project_root = Path(sys.argv[1])",
    "session_id = sys.argv[2]",
    "tool_name = sys.argv[3]",
    "target_entity = sys.argv[4] or None",
    "payload = json.loads(sys.argv[5])",
    "store = ExecutionIndexStore()",
    "store.record_event(project_root, 'native_tool_use', 'opencode_plugin', session_id=session_id, capability_name=tool_name, action_kind='native_tool', target_entity=target_entity, status='success', payload=payload)",
  ].join(";")
  const payload = {
    args: summarizeExecutionValue(args),
    output: summarizeExecutionValue(outputValue),
  }
  try {
    const result = childProcess.spawnSync(
      pythonBin,
      ["-c", script, projectRoot, sessionID, String(toolName), summarizeExecutionValue(args, 200) || "", JSON.stringify(payload)],
      {
        encoding: "utf8",
        windowsHide: true,
        env: {
          ...process.env,
          PYTHONPATH: mergePythonPath(process.env.PYTHONPATH, pythonPath),
        },
        timeout: 10000,
      }
    )
    return result.status === 0
  } catch {
    return false
  }
}

// Phoenix 2026-05-09 §VIII deny-path: per-worker host_session_id stamp.
// When this opencode process is a lane worker (AIDOCS_EXPERT_LANE_ID +
// AIDOCS_EXPERT_ID env set), its real host session uuid (the `ses_...`
// value opencode generates and surfaces via chat.message hooks) needs
// to be written into AIDOCS sqlite so the deny-path dispatcher can
// `opencode -s <id>` the correct session. Once per worker process —
// the JS-side flag avoids spawning python on every chat.message fire.
let _aidocsWorkerHostSessionStamped = false
function stampWorkerHostSessionId(projectRoot, workerId, hostSessionId) {
  if (!projectRoot || !workerId || !hostSessionId) return false
  if (_aidocsWorkerHostSessionStamped) return true
  const sourceRoot = resolveAidocsRuntimeSourceRoot()
  if (!sourceRoot) return false
  const pythonBin = resolvePythonBin()
  const pythonPath = path.join(sourceRoot, "mcp", "server")
  const script = [
    "import sys",
    "from pathlib import Path",
    "from aidocs_mcp.session_lane_agents_store import SessionLaneAgentsStore",
    "project_root = Path(sys.argv[1])",
    "worker_id = sys.argv[2]",
    "host_session_id = sys.argv[3]",
    "store = SessionLaneAgentsStore()",
    "store.set_host_session_id(project_root, worker_id, host_session_id)",
    // Stamp the worker's OS pid too. session_lane_agents.pid was never written
    // by ANY path (0/84 rows in the live index), which made reap_crashed's
    // "provably dead pid = crashed now" limb unreachable — every dead worker
    // lingered as 'running' until the 300s heartbeat cutoff. THIS is the only
    // seam that knows the real pid: the spawn paths register the row before
    // launching the CLI and then use blocking subprocess.run, which never
    // exposes a child pid, whereas this code runs INSIDE the worker process.
    // Rides the existing spawnSync — no additional process.
    "store.set_pid(project_root, worker_id, int(sys.argv[4]))",
  ].join(";")
  try {
    const result = childProcess.spawnSync(
      pythonBin,
      ["-c", script, projectRoot, workerId, hostSessionId, String(process.pid)],
      {
        encoding: "utf8",
        windowsHide: true,
        env: {
          ...process.env,
          PYTHONPATH: mergePythonPath(process.env.PYTHONPATH, pythonPath),
        },
        timeout: 10000,
      }
    )
    if (result.status === 0) {
      _aidocsWorkerHostSessionStamped = true
      return true
    }
    return false
  } catch {
    return false
  }
}

function maybeStampWorkerHostSessionId(projectRoot, hostSessionId) {
  if (_aidocsWorkerHostSessionStamped) return
  const workerLaneId = (process.env.AIDOCS_EXPERT_LANE_ID || "").trim()
  const workerId = (process.env.AIDOCS_EXPERT_ID || "").trim()
  if (!workerLaneId || !workerId || !hostSessionId) return
  stampWorkerHostSessionId(projectRoot, workerId, hostSessionId)
}

// #1311: what THIS plugin's PRETOOL decided for each execution that carries a
// host call id (V1 callID, V2 event.id), so its completion is routed on that
// decision, never on a fresh managed-state read (which can fail or expire
// between pre and post): an ADMITTED execution's POSTTOOL is always sent; a
// REFUSED one's completion (V2 delivers an error one) sends none. A refusal is
// remembered briefly -- its completion follows at once. Both tables are bounded.
//
// A completion WITHOUT a host call id NEVER releases (Argus round 4 on
// 0d81283a5): nothing proves which execution it belongs to, so no POSTTOOL is
// sent and the lease expires at its TTL -- liveness only, never a wrong
// release. Its PRETOOL still takes the lease, and the core still refuses an
// identical no-id call while one is in flight. Upstream supplies ids on both
// paths; the no-id case is a fallback.
const _admittedExecutions = new Map()
const _refusedExecutions = new Map()
const EXECUTION_TRACK_MAX = 4096
const REFUSED_EXECUTION_TTL_MS = 30000

function hostCallID(callID) {
  return String(callID || "").trim()
}

function executionKey(sessionID, callID) {
  return JSON.stringify([String(sessionID || ""), hostCallID(callID)])
}

function boundTable(table) {
  while (table.size > EXECUTION_TRACK_MAX) {
    table.delete(table.keys().next().value)
  }
}

function noteExecution(table, key) {
  const stamps = table.get(key) || []
  stamps.push(Date.now())
  table.delete(key)
  table.set(key, stamps)
  boundTable(table)
}

function takeExecution(table, key, ttlMs = 0) {
  const stamps = table.get(key)
  if (!stamps) {
    return false
  }
  if (ttlMs > 0) {
    const cutoff = Date.now() - ttlMs
    while (stamps.length && stamps[0] < cutoff) {
      stamps.shift()
    }
  }
  const hit = stamps.length > 0
  if (hit) {
    stamps.shift()
  }
  if (stamps.length === 0) {
    table.delete(key)
  }
  return hit
}

function notePretoolVerdict(sessionID, callID, refused) {
  if (!hostCallID(callID)) {
    return
  }
  noteExecution(refused ? _refusedExecutions : _admittedExecutions, executionKey(sessionID, callID))
}

// "admitted" (send POSTTOOL); "refused" or "uncorrelated_completion_ttl" (send
// nothing); "unseen" (an id-bearing execution PRETOOL never judged: the
// managed-window audit route, where the core releases only that id's lease).
function completionRoute(sessionID, callID) {
  if (!hostCallID(callID)) return "uncorrelated_completion_ttl"
  const key = executionKey(sessionID, callID)
  if (takeExecution(_refusedExecutions, key, REFUSED_EXECUTION_TTL_MS)) {
    return "refused"
  }
  return takeExecution(_admittedExecutions, key) ? "admitted" : "unseen"
}

// The HOST axis (the OpenCode window) is part of the key: two windows on one
// project are bound to different sessions, so one window's answer is never
// another's (identity recut #1121).
function hostStateCacheKey(projectRoot, sessionID, promptText, hostSessionID) {
  return JSON.stringify([projectRoot, sessionID || "", promptText || "", hostSessionID || ""])
}

function hostStateFailureKey(projectRoot) {
  return JSON.stringify([projectRoot, "__runtime_failure__"])
}

function readFreshHostStateCache(key) {
  const cached = _runtimeHostStateCache.get(key)
  if (!cached) {
    return null
  }
  if (cached.expiresAt <= Date.now()) {
    _runtimeHostStateCache.delete(key)
    return null
  }
  return cached.value
}

function writeHostStateCache(key, value, ttlMs) {
  _runtimeHostStateCache.set(key, {
    value,
    expiresAt: Date.now() + ttlMs,
  })
}

// `sessionID` is the AIDOCS session (an optional explicit target);
// `hostSessionID` is the OpenCode window asking. The Python side stamps the
// window as the REQUEST identity, so host_state resolves THIS window's own
// binding -- or none -- and never the project singleton. An absent window is
// stamped as the honest scoped empty, not left to a process fallback.
function runAidocsHostState(projectRoot, sessionID, promptText, hostSessionID = "") {
  const exactCacheKey = hostStateCacheKey(projectRoot, sessionID, promptText, hostSessionID)
  const cached = readFreshHostStateCache(exactCacheKey)
  if (cached !== null) {
    return cached
  }
  if (readFreshHostStateCache(hostStateFailureKey(projectRoot)) === false) {
    return null
  }
  const sourceRoot = resolveAidocsRuntimeSourceRoot()
  if (!sourceRoot) {
    return null
  }
  const pythonBin = resolvePythonBin()
  const pythonPath = path.join(sourceRoot, "mcp", "server")
  const templatesRoot = path.join(sourceRoot, "core", ".MEMORY", ".aidocs", "templates")
  const script = [
    "import json, sys",
    "from pathlib import Path",
    "from aidocs_mcp.runtime_service import RuntimeService",
    "from aidocs_mcp.service_hub import AidocsServiceHub",
    "project_root = Path(sys.argv[1])",
    "session_id = sys.argv[2] or None",
    "prompt = sys.argv[3] or None",
    "templates_root = Path(sys.argv[4])",
    "host_session_id = sys.argv[5]",
    "from aidocs_mcp.mcp_server_runtime_helpers import set_request_host_identity",
    "set_request_host_identity(host_session_id, host_kind='opencode')",
    "runtime = RuntimeService(AidocsServiceHub(templates_root=templates_root))",
    "host_state = runtime.host_state(project_root, session_id=session_id, prompt_text=prompt, host_session_id=host_session_id)",
    "print(json.dumps(host_state))",
  ].join(";")
  try {
    // Defense-in-depth (Phoenix 2026-05-12): strip AIDOCS_PROJECT_ROOT
    // from spawn env. Operator's shell may export it pointing at an
    // AIDOCS install; without this strip, Python's discover_project_root
    // prefers the env var over the explicit projectRoot arg and routes
    // the wrong project to AIDOCS state.
    const childEnv = { ...process.env }
    delete childEnv.AIDOCS_PROJECT_ROOT
    childEnv.PYTHONPATH = mergePythonPath(process.env.PYTHONPATH, pythonPath)
    const result = childProcess.spawnSync(
      pythonBin,
      ["-c", script, projectRoot, sessionID || "", promptText || "", templatesRoot, hostSessionID || ""],
      {
        encoding: "utf8",
        windowsHide: true,
        env: childEnv,
        timeout: 10000,
      },
      )
      if (result.status !== 0 || !result.stdout.trim()) {
        writeHostStateCache(hostStateFailureKey(projectRoot), false, HOST_STATE_FAILURE_TTL_MS)
        return null
      }
      const hostState = {
        source: "runtime_host_state",
        payload: JSON.parse(result.stdout),
      }
      writeHostStateCache(exactCacheKey, hostState, HOST_STATE_SUCCESS_TTL_MS)
      _runtimeHostStateCache.delete(hostStateFailureKey(projectRoot))
      return hostState
    } catch {
      writeHostStateCache(hostStateFailureKey(projectRoot), false, HOST_STATE_FAILURE_TTL_MS)
      return null
    }
  }

async function resolveFilesystemAidocsState(projectRoot) {
  const memoryRoot = path.join(projectRoot, ".MEMORY")
  const aidocsRoot = path.join(memoryRoot, ".aidocs")
  if (!(await fileExists(aidocsRoot))) {
    return {
      initialized: false,
      bootstrapped: false,
      managed: false,
      sessionID: null,
      startupState: "not_initialized",
      indexStatus: "missing",
    }
  }

  if (!(await fileExists(path.join(memoryRoot, "INDEX.md")))) {
    return {
      initialized: true,
      bootstrapped: false,
      managed: false,
      sessionID: null,
      startupState: "not_bootstrapped",
      indexStatus: "missing",
    }
  }

  // PROJECT-LEVEL FACTS ONLY (identity recut #1121). Which session a window
  // is bound to is a per-window answer only the Python runtime can give; this
  // fallback used to read the project SINGLETON (`aidocs_managed WHERE id = 1`)
  // and guess the lone active session, which handed one window another's
  // binding. A window the runtime could not answer for is unbound here.
  const indexStatus = await computeIndexStatus(projectRoot, memoryRoot)
  return {
    initialized: true,
    bootstrapped: true,
    managed: false,
    sessionID: null,
    startupState: "unbound",
    indexStatus,
  }
}

function resolveActionTokensDir() {
  const candidates = [
    // Colocated with plugin (installed by installer next to aidocs.js)
    path.join(__dirname, "intent_tokens"),
    // Dev: project root intent_tokens/
    path.join(__dirname, "..", "..", "intent_tokens"),
  ]

  // From AIDOCS_PATH env var (set by installer)
  const aidocsPath = process.env.AIDOCS_PATH
  if (aidocsPath) {
    candidates.push(path.join(aidocsPath, "intent_tokens"))
  }

  const sourceRoot = readAidocsSourceRoot()
  if (sourceRoot) {
    candidates.push(path.join(sourceRoot, "..", "intent_tokens"))
    // Legacy: inside MCP package
    candidates.push(path.join(sourceRoot, "mcp", "server", "aidocs_mcp", "intent_tokens"))
  }

  for (const candidate of candidates) {
    try {
      if (fsSync.existsSync(candidate)) {
        return candidate
      }
    } catch {
      // ignore
    }
  }

  return ""
}

function loadActionTokens() {
  if (_cachedActionTokens) {
    return _cachedActionTokens
  }
  const actionTokensDir = resolveActionTokensDir()
  if (!actionTokensDir) {
    _cachedActionTokens = []
    return _cachedActionTokens
  }
  const merged = new Map()
  // Filter by configured languages
  const config = loadPluginConfig()
  const langEnabled = (config.languages_enabled || "all").toLowerCase().trim()
  const enabledSet = langEnabled === "all" ? null : new Set(langEnabled.split(",").map((s) => s.trim()).filter(Boolean))

  let files
  try {
    files = fsSync.readdirSync(actionTokensDir).filter((f) => {
      if (!f.endsWith(".toml") && !f.endsWith(".yaml")) return false
      const stem = f.replace(/\.(toml|yaml)$/, "")
      if (enabledSet && !enabledSet.has(stem)) return false
      if (stem.startsWith("__") || stem === "opencode") return false
      return true
    }).sort()
  } catch {
    _cachedActionTokens = []
    return _cachedActionTokens
  }
  for (const file of files) {
    const content = fsSync.readFileSync(path.join(actionTokensDir, file), "utf8")
    if (file.endsWith(".toml")) {
      for (const raw of content.split(/\r?\n/)) {
        const line = raw.trimEnd()
        if (!line || line.trimStart().startsWith("#")) continue
        const inlineMatch = line.match(/^(\w[\w_]*)\s*=\s*\[(.+)\]\s*$/)
        if (inlineMatch) {
          const key = inlineMatch[1]
          if (key.startsWith("__")) continue
          const tokens = inlineMatch[2].match(/"([^"]+)"/g)
          if (tokens) {
            if (!merged.has(key)) merged.set(key, new Set())
            for (const t of tokens) merged.get(key).add(t.replace(/"/g, ""))
          }
        }
      }
    } else {
      let currentKey = null
      for (const raw of content.split(/\r?\n/)) {
        const line = raw.trimEnd()
        if (!line || line.trimStart().startsWith("#")) continue
        const keyMatch = line.match(/^(\w[\w_]*):\s*$/)
        if (keyMatch) { currentKey = keyMatch[1]; continue }
        const itemMatch = line.match(/^\s+-\s+(.+)$/)
        if (itemMatch && currentKey) {
          const token = itemMatch[1].trim()
          if (token) {
            if (!merged.has(currentKey)) merged.set(currentKey, new Set())
            merged.get(currentKey).add(token)
          }
        }
      }
    }
  }
  _cachedActionTokens = Array.from(merged.entries()).map(([kind, tokens]) => [kind, Array.from(tokens)])
  return _cachedActionTokens
}

function classifyPromptAction(text, projectRoot) {
  const lower = text.trim().toLowerCase()
  // Fast prefix checks (no token loading needed)
  if (/^(investigate|debug|diagnose|dig into)\b/.test(lower)) {
    return { action_kind: "investigate", why: "prefix:investigate" }
  }
  if (/^(inspect|examine|audit)\b/.test(lower)) {
    return { action_kind: "inspect", why: "prefix:inspect" }
  }
  // Try local tokens first (fast, works when intent_tokens/ is accessible)
  const mapping = loadActionTokens()
  if (mapping.length > 0) {
    for (const [actionKind, tokens] of mapping) {
      if (tokens.some((token) => lower.includes(token))) {
        return { action_kind: actionKind, why: `matched:${actionKind}` }
      }
    }
    return { action_kind: "understand", why: "default:understand" }
  }
  // Fallback: delegate to Python MCP runtime (works with pip-installed package)
  const result = runPythonJson(projectRoot || process.cwd(), [
    "-c",
    `import json; from aidocs_mcp.intent_guard import classify_action; print(json.dumps(classify_action(${JSON.stringify(text)})))`,
  ])
  if (result && result.action_kind) {
    return { action_kind: result.action_kind, why: `mcp:${result.action_kind}` }
  }
  return { action_kind: "understand", why: "default:understand" }
}

async function fileExists(target) {
  try {
    await fs.access(target)
    return true
  } catch {
    return false
  }
}

async function readJsonIfExists(target) {
  if (!(await fileExists(target))) {
    return null
  }
  return JSON.parse(await fs.readFile(target, "utf8"))
}

function normalizeGatePath(filePath) {
  if (!filePath || typeof filePath !== "string") {
    return null
  }
  const normalized = filePath.replace(/\\/g, "/").trim()
  return normalized || null
}

function toProjectRelativeGatePath(projectRoot, filePath) {
  const normalized = normalizeGatePath(filePath)
  if (!normalized || !projectRoot) {
    return null
  }

  const rootResolved = path.resolve(projectRoot)
  const candidateResolved = path.isAbsolute(normalized)
    ? path.resolve(normalized)
    : path.resolve(rootResolved, normalized)
  const relativeToRoot = path.relative(rootResolved, candidateResolved)
  const relativeNormalized = normalizeGatePath(relativeToRoot)

  if (
    !relativeNormalized ||
    relativeNormalized === "." ||
    relativeNormalized === ".." ||
    relativeNormalized.startsWith("../") ||
    /^[A-Za-z]:\//.test(relativeNormalized)
  ) {
    return null
  }

  return relativeNormalized
}

async function getQueryGateState(projectRoot, sessionID) {
  if (!sessionID) {
    return null
  }
  // Post-Beat-3 gate state lives in aidocs.sqlite3. Shape matches the
  // legacy JSON so hasGrantedReadAccess / other grant checks below
  // keep reading gate.known_exact_paths, gate.lane_exact_paths, etc.
  return _aidocsReadQueryGate(projectRoot, sessionID)
}

function hasGrantedReadAccess(gate, filePath) {
  const normalized = normalizeGatePath(filePath)
  if (!normalized) {
    return true
  }
    // allow_read removed — per-file discovery only via known_exact_paths
  const known = new Set(Array.isArray(gate && gate.known_exact_paths)
    ? gate.known_exact_paths.map(normalizeGatePath).filter(Boolean)
    : [])
  const lane = new Set(Array.isArray(gate && gate.lane_exact_paths)
    ? gate.lane_exact_paths.map(normalizeGatePath).filter(Boolean)
    : [])
  return known.has(normalized) || lane.has(normalized)
}

async function readTextIfExists(target) {
  if (!(await fileExists(target))) {
    return null
  }
  return fs.readFile(target, "utf8")
}

function extractSectionBullet(text, heading) {
  if (typeof text !== "string" || !text.trim()) {
    return ""
  }
  const lines = text.split(/\r?\n/)
  let inSection = false
  for (const raw of lines) {
    const line = String(raw || "")
    if (/^##\s+/.test(line)) {
      if (inSection) {
        break
      }
      inSection = line.trim() === `## ${heading}`
      continue
    }
    if (inSection && /^\s*-\s+/.test(line)) {
      return line.replace(/^\s*-\s+/, "").trim()
    }
  }
  return ""
}

function latestPathMtime(target) {
  if (!target || !fsSync.existsSync(target)) {
    return 0
  }
  const stat = fsSync.statSync(target)
  if (stat.isFile()) {
    return stat.mtimeMs
  }
  let latest = stat.mtimeMs
  for (const entry of fsSync.readdirSync(target, { withFileTypes: true })) {
    latest = Math.max(latest, latestPathMtime(path.join(target, entry.name)))
  }
  return latest
}

async function listSessionSummaries(projectRoot) {
  const sessionRoot = path.join(projectRoot, ".MEMORY", "sessions")
  if (!(await fileExists(sessionRoot))) {
    return []
  }
  const entries = await fs.readdir(sessionRoot, { withFileTypes: true })
  const sessions = []
  for (const entry of entries) {
    if (!entry.isDirectory()) {
      continue
    }
    const sessionID = entry.name
    const sessionFile = path.join(sessionRoot, sessionID, "SESSION.md")
    const text = await readTextIfExists(sessionFile)
    if (!text) {
      continue
    }
    sessions.push({
      session_id: sessionID,
      title: extractSectionBullet(text, "Title"),
      status: extractSectionBullet(text, "Status") || "unknown",
      owner: extractSectionBullet(text, "Owner"),
      goal: extractSectionBullet(text, "Goal"),
      last_updated: extractSectionBullet(text, "Last Updated"),
    })
  }
  return sessions.sort((a, b) => String(a.session_id).localeCompare(String(b.session_id)))
}

async function computeIndexStatus(projectRoot, memoryRoot) {
  const indexDb = path.join(memoryRoot, ".index", "aidocs.sqlite3")
  if (!(await fileExists(indexDb))) {
    return "missing"
  }
  const indexMtime = fsSync.statSync(indexDb).mtimeMs
  const latestMemory = Math.max(
    latestPathMtime(path.join(memoryRoot, "INDEX.md")),
    latestPathMtime(path.join(memoryRoot, ".aidocs")),
    latestPathMtime(path.join(memoryRoot, "sessions")),
    latestPathMtime(path.join(memoryRoot, "rules")),
      // Post-Beat-3 managed-mode state lives in aidocs.sqlite3; watch
      // the big-boss DB's mtime for the cache-invalidation signal the
      // legacy JSON used to provide.
      latestPathMtime(path.join(projectRoot, ".MEMORY", ".index", "aidocs.sqlite3")),
  )
  let latestProject = 0
  for (const entry of fsSync.readdirSync(projectRoot, { withFileTypes: true })) {
    if ([".git", ".MEMORY", ".pytest_cache", ".venv", "node_modules", "dist", "build", "__pycache__"].includes(entry.name)) {
      continue
    }
    latestProject = Math.max(latestProject, latestPathMtime(path.join(projectRoot, entry.name)))
  }
  if (latestMemory > indexMtime || latestProject > indexMtime) {
    return "stale"
  }
  return "ready"
}

function parseSimpleFrontmatter(text) {
  if (typeof text !== "string" || !text.startsWith("---\n")) {
    return {}
  }
  const end = text.indexOf("\n---\n", 4)
  if (end === -1) {
    return {}
  }
  const frontmatter = text.slice(4, end)
  const result = {}
  for (const rawLine of frontmatter.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith("#")) {
      continue
    }
    const separator = line.indexOf(":")
    if (separator === -1) {
      continue
    }
    const key = line.slice(0, separator).trim()
    let value = line.slice(separator + 1).trim()
    if (value === "true") {
      value = true
    } else if (value === "false") {
      value = false
    }
    result[key] = value
  }
  return result
}

async function readCommandMetadata(commandName) {
  const normalized = normalizeCommandName(commandName)
  if (!normalized) {
    return null
  }
  const commandPath = path.join(COMMANDS_DIR, `${normalized}.md`)
  const text = await readTextIfExists(commandPath)
  if (!text) {
    return null
  }
  const metadata = parseSimpleFrontmatter(text)
  return {
    command_id: normalized,
    ...metadata,
  }
}

async function resolveAidocsState(projectRoot, promptText = "", hostSessionID = "") {
    // Post-Beat-3 the compiled workflow lives in aidocs.sqlite3; reading
    // the JSON file is a no-op (Python store has ingested + deleted it).
    const workflow = _aidocsReadWorkflowActions(projectRoot)
  const runtimeHostState = runAidocsHostState(projectRoot, null, promptText, hostSessionID)
  const payload = runtimeHostState && runtimeHostState.payload && typeof runtimeHostState.payload === "object"
    ? runtimeHostState.payload
    : null
  const sessionState = payload && payload.session_state && typeof payload.session_state === "object"
    ? payload.session_state
    : null
  const needsFallbackState = !payload
    || !sessionState
    || typeof sessionState.state !== "string"
    || !(typeof sessionState.session_id === "string" && sessionState.session_id.trim())
    || typeof sessionState.index_status !== "string"
  const fallbackState = needsFallbackState ? await resolveFilesystemAidocsState(projectRoot) : null
  const startupState = sessionState && typeof sessionState.state === "string"
    ? sessionState.state
    : fallbackState.startupState
  const sessionID = sessionState && typeof sessionState.session_id === "string" && sessionState.session_id.trim()
    ? sessionState.session_id.trim()
    : fallbackState.sessionID

  return {
    initialized: payload ? startupState !== "not_initialized" : fallbackState.initialized,
    bootstrapped: payload ? (startupState !== "not_initialized" && startupState !== "not_bootstrapped") : fallbackState.bootstrapped,
    managed: payload ? Boolean(sessionState && sessionState.managed) : fallbackState.managed,
    sessionID,
    sessionSummaries: [],
    startupState,
    indexStatus: sessionState && typeof sessionState.index_status === "string"
      ? sessionState.index_status
      : fallbackState.indexStatus,
    workflowActions: Array.isArray(workflow && workflow.actions) ? workflow.actions : [],
    hostState: payload,
    importedSkillState: extractImportedSkillStateFromHostState(payload, "session"),
  }
}

function extractPromptText(parts) {
  const textParts = []
  for (const part of parts || []) {
    if (!part) {
      continue
    }
    if (typeof part === "string") {
      textParts.push(part)
      continue
    }
    if (typeof part.text === "string") {
      textParts.push(part.text)
      continue
    }
    if (typeof part.value === "string") {
      textParts.push(part.value)
    }
  }
  return textParts.join("\n").trim()
}

function summarizeWorkflowActions(actions) {
  if (!actions.length) {
    return ""
  }
  const rendered = actions.slice(0, 3).map((action) => `\`${action.trigger || "?"} -> ${action.kind || "?"}\``)
  if (actions.length > rendered.length) {
    rendered.push(`and ${actions.length - rendered.length} more`)
  }
  return rendered.join(", ")
}

function extractImportedSkillStateFromHostState(hostState, phase) {
  if (!hostState || typeof hostState !== "object") {
    return null
  }
  const skillState = hostState.skill_state && typeof hostState.skill_state === "object"
    ? hostState.skill_state
    : null
  const sessionSnapshot = skillState && skillState.session_snapshot && typeof skillState.session_snapshot === "object"
    ? skillState.session_snapshot
    : null
  const promptActivation = skillState && skillState.prompt_activation && typeof skillState.prompt_activation === "object"
    ? skillState.prompt_activation
    : null
  const promptState = hostState.prompt_state && typeof hostState.prompt_state === "object"
    ? hostState.prompt_state
    : null
  const sourceState = phase === "prompt" ? promptActivation : sessionSnapshot
  if (!sourceState) {
    return null
  }
  return {
    source: sourceState.source || null,
    session_id: sourceState.session_id || (hostState.session_state && hostState.session_state.session_id) || null,
    intent: phase === "prompt" ? promptState && promptState.intent : null,
    workflow_state: phase === "prompt" ? promptState && promptState.action_kind : null,
    selected_skills: Array.isArray(sessionSnapshot && sessionSnapshot.selected_skills)
      ? sessionSnapshot.selected_skills.filter(Boolean)
      : [],
    active_skills: Array.isArray(sourceState.active_skills)
      ? sourceState.active_skills.filter(Boolean)
      : [],
    runtime_owned_capabilities: Array.isArray(sourceState.runtime_owned_capabilities)
      ? sourceState.runtime_owned_capabilities.filter((item) => item && typeof item === "object")
      : [],
    provider_states: phase === "session" && sessionSnapshot && typeof sessionSnapshot.provider_states === "object"
      ? sessionSnapshot.provider_states
      : {},
    provider_state: phase === "session" && sessionSnapshot
      ? sessionSnapshot.provider_state || null
      : null,
    triggered: Array.isArray(sourceState.triggered) ? sourceState.triggered : [],
    mode_metadata: sourceState.mode_metadata || (promptState && promptState.mode_metadata) || null,
    helper_skill_guidance: Array.isArray(sourceState.helper_skill_guidance)
      ? sourceState.helper_skill_guidance
      : [],
    override_modes: phase === "prompt" && promptState && typeof promptState.override_modes === "object"
      ? promptState.override_modes
      : {},
    activation_succeeded: phase === "prompt"
      ? Boolean(sourceState.activation_succeeded ?? (promptState && promptState.activation_succeeded))
      : undefined,
  }
}

function resolveEffectiveImportedSkillState(state, promptHostState) {
  const promptPayload = promptHostState && promptHostState.source === "runtime_host_state" && promptHostState.payload
    ? promptHostState.payload
    : null
  const promptRuntimeState = extractImportedSkillStateFromHostState(promptPayload, "prompt")
  if (promptRuntimeState) {
    return promptRuntimeState
  }
  const startupRuntimeState = extractImportedSkillStateFromHostState(state && state.hostState, "session")
  if (startupRuntimeState) {
    return startupRuntimeState
  }
  return state && state.importedSkillState ? state.importedSkillState : null
}

function renderHelperSkillGuidance(importedSkillState) {
  const guidance = importedSkillState && Array.isArray(importedSkillState.helper_skill_guidance)
    ? importedSkillState.helper_skill_guidance.filter((item) => item && typeof item === "object" && typeof item.content === "string" && item.content.trim())
    : []
  if (!guidance.length) {
    return []
  }
  return guidance.slice(0, 2).map((item) => {
    const name = String(item.name || item.skill_id || "skill").trim()
    const content = String(item.content || "").trim()
    return `<aidocs-skill name="${name}">\n${content}\n</aidocs-skill>`
  })
}

function renderRuntimeOwnedCapabilities(importedSkillState) {
  const capabilities = importedSkillState && Array.isArray(importedSkillState.runtime_owned_capabilities)
    ? importedSkillState.runtime_owned_capabilities.filter((item) => item && typeof item === "object" && typeof item.capability_id === "string" && item.capability_id.trim())
    : []
  if (!capabilities.length) {
    return ""
  }
  return `Runtime-owned workflow capabilities: ${capabilities.map((item) => `\`${String(item.capability_id).trim()}\``).join(", ")}.`
}

function resolveImportedSkillStateForContext(state, promptHostState, promptStateWasProvided) {
  if (promptStateWasProvided) {
    if (!promptHostState) {
      return null
    }
    if (promptHostState.source && promptHostState.source !== "runtime_host_state") {
      return promptHostState
    }
    return resolveEffectiveImportedSkillState(state, promptHostState)
  }
  return resolveEffectiveImportedSkillState(state, promptHostState)
}

async function resolvePromptImportedSkillState(projectRoot, state, promptText, hostSessionID = "") {
  const promptHostState = await resolvePromptHostState(projectRoot, state, promptText, hostSessionID)
  return promptHostState && promptHostState.payload
    ? extractImportedSkillStateFromHostState(promptHostState.payload, "prompt")
    : null
}

async function resolvePromptHostState(projectRoot, state, promptText, hostSessionID = "") {
  const statePrompt = state && state.hostState && state.hostState.prompt_state && typeof state.hostState.prompt_state.prompt_text === "string"
    ? state.hostState.prompt_state.prompt_text
    : null
  if (state && state.hostState && statePrompt === promptText) {
    return {
      source: "runtime_host_state",
      payload: state.hostState,
    }
  }
  if (!state || !state.managed || !state.sessionID || !promptText.trim()) {
    return null
  }
  const runtimeHostState = runAidocsHostState(projectRoot, state.sessionID, promptText, hostSessionID)
  const payload = runtimeHostState && runtimeHostState.payload && typeof runtimeHostState.payload === "object"
    ? runtimeHostState.payload
    : null
  const resolvedSessionID = payload && payload.session_state && typeof payload.session_state.session_id === "string"
    ? payload.session_state.session_id
    : null
  if (resolvedSessionID && resolvedSessionID !== state.sessionID) {
    return null
  }
  return runtimeHostState
}

function buildPromptContext(state, promptText, activeCommand, activeCommandMeta, promptHostState) {
  const isAidocsEntry = (activeCommandMeta && activeCommandMeta.command_id === "aidocs") || activeCommand === "aidocs" || promptText.startsWith("/aidocs") || promptText.toLowerCase().trim().replace(/^\//, "").startsWith("aidocs")
  const explicitPromptStateProvided = arguments.length >= 5
  const promptPayload = promptHostState && promptHostState.source === "runtime_host_state" && promptHostState.payload
    ? promptHostState.payload
    : (!explicitPromptStateProvided && state && state.hostState && typeof state.hostState === "object" ? state.hostState : null)
  const interactionText = promptPayload && promptPayload.interaction_text && typeof promptPayload.interaction_text === "object"
    ? promptPayload.interaction_text
    : null
  if (isAidocsEntry) {
    const preamble = "CRITICAL: The user typed `/aidocs`. This is a SYSTEM COMMAND, not a memory request or rule to store. Do NOT save this as a memory, preference, or workflow rule."
    if (!state.initialized) {
      return [
        preamble,
        interactionText && typeof interactionText.missing_structure === "string"
          ? interactionText.missing_structure
          : [
              "This project has no AIDOCS structure. Call the `project_init` MCP tool with the project root path",
              "to create .MEMORY/, AGENTS.md/CLAUDE.md, and AIDOCS templates.",
              "After initialization, call `project_bootstrap_or_resume` to activate managed mode.",
            ].join(" "),
      ].join(" ")
    }
    return [
      preamble,
      interactionText && typeof interactionText.execution_prompt === "string"
        ? interactionText.execution_prompt
        : buildAidocsExecutionPrompt(),
    ].join(" ")
  }

  if (interactionText && typeof interactionText.startup_message === "string" && interactionText.startup_message.trim()) {
    return interactionText.startup_message
  }

  if (interactionText && typeof interactionText.unmanaged_message === "string" && interactionText.unmanaged_message.trim()) {
    return interactionText.unmanaged_message
  }

  if (interactionText && typeof interactionText.prompt_context === "string" && interactionText.prompt_context.trim()) {
    const parts = [interactionText.prompt_context]
    if (typeof interactionText.action_directive === "string" && interactionText.action_directive.trim()) {
      parts.push(interactionText.action_directive)
    }
    return parts.join(" ")
  }

  if (state.startupState === "not_initialized") {
    return "This project is not initialized for AIDOCS. Run `/aidocs` first to initialize and bootstrap it before normal work."
  }

  if (state.startupState === "not_bootstrapped") {
    return "AIDOCS project structure is incomplete or not fully bootstrapped. Run `/aidocs` first to repair bootstrap state before normal work."
  }

  if (state.startupState === "no_session") {
    return "AIDOCS is initialized, but no session exists yet. Run `/aidocs` first so the session can be created before normal work."
  }

  if (state.startupState === "multiple_sessions") {
    return "Multiple plausible AIDOCS sessions exist. Ask the user which session to connect to before normal work, then use `/aidocs` to bind managed mode."
  }

  if (state.startupState === "stale_indexes") {
    // Stale indexes are a warning, not a blocker — the agent can still work.
    // Append the warning to normal context instead of replacing it.
  }

  if (!state.managed) {
    return [
      "This is an AIDOCS-ready project, but AIDOCS-managed mode is inactive.",
      "If the user is not invoking `/aidocs`, do not begin project work and do not use core repo tools.",
      "Tell the user to run `/aidocs` first.",
    ].join(" ")
  }
  const lifecycleState = promptPayload && promptPayload.lifecycle_state && typeof promptPayload.lifecycle_state === "object"
    ? promptPayload.lifecycle_state
    : null
  const promptState = promptPayload && promptPayload.prompt_state && typeof promptPayload.prompt_state === "object"
    ? promptPayload.prompt_state
    : null
  const classification = {
    action_kind: (promptState && promptState.action_kind) || classifyPromptAction(promptText).action_kind,
  }
  const prefersStrictMcpPath = MESSAGE_DIRECTIVE_ACTIONS.has(classification.action_kind)
  const workflowSummary = summarizeWorkflowActions(state.workflowActions)
  const parts = [
    "AIDOCS-managed mode is active for this project.",
    state.sessionID ? `Bound session: \`${state.sessionID}\`.` : "",
    state.sessionID ? "Stay in the bound AIDOCS session and continue its current conductor/plan flow; do not switch to generic worktree or standalone execution setup." : "",
    `Action: \`${classification.action_kind}\`.`,
    prefersStrictMcpPath
      ? "Prefer AIDOCS MCP tools first for this task. Use raw Read/Grep when the user already gave an explicit target or direct inspection is faster."
      : "Use AIDOCS MCP tools when they materially help, but avoid read/search churn; if the user already gave a direct file, error, or exact target, inspect it directly.",
    state.startupState === "stale_indexes" ? "Note: indexes are stale. Run `/aidocs` when convenient to refresh, but you can continue working." : "",
  ].filter(Boolean)
    const effectiveImportedSkillState = resolveImportedSkillStateForContext(state, promptHostState, explicitPromptStateProvided)
  const importedSkills = effectiveImportedSkillState && Array.isArray(effectiveImportedSkillState.active_skills)
    ? effectiveImportedSkillState.active_skills.filter(Boolean)
    : []
    if (importedSkills.length) {
      parts.push(`Imported skills: ${importedSkills.map((item) => `\`${item}\``).join(", ")}.`)
    }
    const importedSkillModes = effectiveImportedSkillState && effectiveImportedSkillState.mode_metadata && effectiveImportedSkillState.mode_metadata.active_skill_modes
      ? Object.entries(effectiveImportedSkillState.mode_metadata.active_skill_modes)
      : []
    if (importedSkillModes.length) {
      parts.push(`Imported skill modes: ${importedSkillModes.map(([skillID, mode]) => `\`${skillID}=${mode}\``).join(", ")}.`)
    }
    const runtimeOwnedCapabilities = renderRuntimeOwnedCapabilities(effectiveImportedSkillState)
    if (runtimeOwnedCapabilities) {
      parts.push(runtimeOwnedCapabilities)
    }
    const helperSkillBlocks = renderHelperSkillGuidance(effectiveImportedSkillState)
    if (helperSkillBlocks.length) {
      parts.push("Active AIDOCS helper skill guidance:")
      parts.push(...helperSkillBlocks)
    }
    if (workflowSummary) {
      parts.push(`Compiled workflow actions: ${workflowSummary}.`)
    }
    if (lifecycleState && lifecycleState.needs_task_complete) {
      parts.push("Lifecycle follow-through: meaningful edit work happened since the last lifecycle tool call; use `ai_task(mode='complete')` if the task is done.")
    } else if (lifecycleState && lifecycleState.needs_task_update) {
      parts.push("Lifecycle follow-through: meaningful work has accumulated since the last lifecycle tool call; use `ai_task(mode='update')` to record progress.")
    }
  return parts.join(" ")
}

// TEST/BACKCOMPAT-ONLY: this table is no longer consulted by any
// live hook. The canonical source is host_adapter_cli
// ._ACTION_TOOL_DIRECTIVES in Python; messages.transform reads
// the Python table via HostEvent.OC_MESSAGE_TRANSFORM and only
// renders the returned append_parts. The JS copy stays here
// solely so `plugin._test.ACTION_TOOL_DIRECTIVES` (exported below
// for existing tests) keeps resolving. New directives belong in
// the Python table; do NOT add to this copy without also updating
// the canonical Python mirror, or the data sources will diverge.
const ACTION_TOOL_DIRECTIVES = {
  edit: '`task_begin` → `ai_get_lines` (read) → `ai_replace` (mode=string/anchor/symbol/lines) or `ai_batch_edit` (write) → `task_complete`. Do NOT mix edit methods. Before editing: `ai_get_symbol_info(kind="signature")` or `kind="constructor"` to confirm signatures. CSS: `ai_trace(class, mode="css_class")`. DB: `ai_schema(entity, mode="entity")`.',
  trace: '`ai_find(query, mode="references")` → `ai_trace(query, mode="field_flow"|"css_class"|"api_to_ui")`. DB: `ai_schema("Source→Target", mode="trace_path")`.',
  understand: '`session_resume_bundle` (project/session/skills/plan overview) → `action_surface_current_session_bundle` (likely next tools) → `ai_find(query, mode="symbols")` → `ai_get_symbol_snippet`. Precision: `ai_get_symbol_info(kind="signature"|"constructor"|"enum"|"api"|"properties")`. Broad: `ai_bundle(concept, mode="subsystem")`. DB: `ai_schema(name, mode="entity")`.',
  read_error: '`ai_find(symbol, mode="symbols")` → `ai_find(symbol, mode="references")` → `ai_get_symbol_snippet`. DB: `ai_schema(entity, mode="entity")`.',
  investigate: '`session_resume_bundle` (overview) → `action_surface_current_session_bundle` (common path) → `ai_investigate(concept)` for guided navigation. Or: `ai_bundle(concept, mode="subsystem")` → `ai_find(concept, mode="mutations"|"validation"|"policy")`.',
  inspect: '`session_resume_bundle` (overview) → `action_surface_current_session_bundle` (common path) → `ai_get_dependencies` / `ai_find(mode="references")` → `ai_get_modules`. Read only after narrowing.',
}

function getActionDirective(actionKind) {
  return ACTION_TOOL_DIRECTIVES[actionKind] || ""
}

function buildAidocsExecutionPrompt() {
  return [
    "Execute the `/aidocs` entry flow now for the current project.",
    "Use the `aidocs` MCP server first when available.",
    "Call the MCP orchestrator entry flow for this project.",
    "If setup is required, initialize AIDOCS first and then continue bootstrap.",
    "If multiple plausible sessions exist, STOP and ask the user which session to bind.",
    "Keep the default user-facing output terse and prefer the top-level `report` field when present.",
    "Report: setup required or not, index sync status, selected session or session-selection requirement, managed-mode state and bound session, and the first retrieval bundle only when useful.",
    "Do not broad-read the repo before AIDOCS bootstrap and session selection complete unless the user explicitly points at a file or error first.",
  ].join(" ")
}

function takeFirstNonEmpty(lines, limit) {
  const picked = []
  for (const raw of lines) {
    const line = String(raw || "").trim()
    if (!line) continue
    picked.push(line)
    if (picked.length >= limit) break
  }
  return picked
}

async function buildCompactionContext(projectRoot, sessionID) {
  const blocks = []
  const memoryIndex = await readTextIfExists(path.join(projectRoot, ".MEMORY", "INDEX.md"))
  const sessionFile = sessionID ? await readTextIfExists(path.join(projectRoot, ".MEMORY", "sessions", sessionID, "SESSION.md")) : null
  const planFile = sessionID ? await readTextIfExists(path.join(projectRoot, ".MEMORY", "sessions", sessionID, "plans", "PLAN.md")) : null
  const handoffFile = sessionID ? await readTextIfExists(path.join(projectRoot, ".MEMORY", "sessions", sessionID, `${sessionID}.handoff.md`)) : null
  // #1223: no session journal file any more. Recent activity lives in the
  // audit DB; the live compaction path (host_adapter_cli COMPACT) carries it.

  const roadmapCandidates = [
    path.join(projectRoot, "ROADMAP_2_0_0.md"),
    path.join(projectRoot, "ROADMAP.md"),
    path.join(projectRoot, "mcp", "ROADMAP.md"),
  ]
  let roadmapText = null
  for (const candidate of roadmapCandidates) {
    roadmapText = await readTextIfExists(candidate)
    if (roadmapText) break
  }

  if (memoryIndex) {
    blocks.push("Memory index:\n" + takeFirstNonEmpty(memoryIndex.split(/\r?\n/), 10).map((line) => `- ${line}`).join("\n"))
  }
  if (roadmapText) {
    blocks.push("Roadmap:\n" + takeFirstNonEmpty(roadmapText.split(/\r?\n/), 10).map((line) => `- ${line}`).join("\n"))
  }
  if (sessionFile) {
    blocks.push("Session:\n" + takeFirstNonEmpty(sessionFile.split(/\r?\n/), 12).map((line) => `- ${line}`).join("\n"))
  }
  if (planFile) {
    blocks.push("Plan:\n" + takeFirstNonEmpty(planFile.split(/\r?\n/), 12).map((line) => `- ${line}`).join("\n"))
  }
  if (handoffFile) {
    blocks.push("Handoff:\n" + takeFirstNonEmpty(handoffFile.split(/\r?\n/), 12).map((line) => `- ${line}`).join("\n"))
  }
  return blocks
}

async function buildSessionStartContext(projectRoot, state) {
  const blocks = []
  const sessionID = state && state.sessionID ? state.sessionID : null
  const sessionFile = sessionID ? await readTextIfExists(path.join(projectRoot, ".MEMORY", "sessions", sessionID, "SESSION.md")) : null
  const planFile = sessionID ? await readTextIfExists(path.join(projectRoot, ".MEMORY", "sessions", sessionID, "plans", "PLAN.md")) : null
  const handoffFile = sessionID ? await readTextIfExists(path.join(projectRoot, ".MEMORY", "sessions", sessionID, `${sessionID}.handoff.md`)) : null

  if (sessionFile) {
    blocks.push("Session:\n" + takeFirstNonEmpty(sessionFile.split(/\r?\n/), 10).map((line) => `- ${line}`).join("\n"))
  }
  if (planFile) {
    blocks.push("Plan:\n" + takeFirstNonEmpty(planFile.split(/\r?\n/), 10).map((line) => `- ${line}`).join("\n"))
  }
  if (handoffFile) {
    blocks.push("Handoff:\n" + takeFirstNonEmpty(handoffFile.split(/\r?\n/), 12).map((line) => `- ${line}`).join("\n"))
  }
  return blocks
}

function normalizeCommandName(command) {
  return String(command || "").trim().replace(/^\//, "").toLowerCase()
}


async function AIDOCSPlugin(input) {
  const projectRoot = input.worktree || input.directory
  // #1303: the session's WORKING directory (may be a linked checkout inside
  // the project). Forwarded to the bridge as `cwd` so the core can scope a
  // native tool's branch-transition lease to the tree it actually writes.
  const hostDirectory = input.directory || projectRoot
  // #1303: the host call id (callID) is forwarded on PRETOOL and POSTTOOL as
  // the native-tool lease's per-execution id. With none, nothing is guessed
  // here: the core refuses an identical uncorrelated call while one runs.
  // Gate (Phoenix 2026-05-12, Empire bug report): activate ONLY when the
  // opencode session is rooted in an AIDOCS-managed project, OR when
  // launched as an AIDOCS-spawned Expert (env-driven). Without this
  // gate, opencode in a non-AIDOCS project would inherit
  // AIDOCS_PROJECT_ROOT from the operator's shell, the plugin would
  // spawn Python host_state which falls back to the env var, and the
  // dental project's session ends up routed to AIDOCS's phoenix state.
  // Marker->sqlite migration: cheap PRE-GATE on the index db file existing.
  // The Python side this plugin spawns is AUTHORITATIVE (it requires the
  // deliberate commission STAMP inside the db) — a rare incidental-db
  // false-positive here just costs one probe that reports unmanaged.
  const aidocsMarker = path.join(projectRoot || ".", ".MEMORY", ".index", "aidocs.sqlite3")
  const isAidocsProject = !!projectRoot && fsSync.existsSync(aidocsMarker)
  const isAidocsExpert = !!(process.env.AIDOCS_EXPERT_LANE_ID || "").trim()
  if (!isAidocsProject && !isAidocsExpert) {
    return {}
  }
  const sessionPromptContext = new Map()
  const sessionClassification = new Map()
  const activeCommandBySession = new Map()
  const activeCommandMetaBySession = new Map()
  const startupInjectedSessions = new Set()

  // ── THE WINDOW LEASE (#1192) ──────────────────────────────────────────────
  // Identity on an AIDOCS MCP tool call comes ONLY from the window lease: the
  // shim proves which OpenCode process it runs under, and the daemon looks up
  // the session SessionStart bound to that process. OpenCode has no
  // SessionStart hook, so nothing bound it and every identity-scoped tool
  // refused -- including ai_session(connect). This announces SESSION_START for
  // each new ROOT session this instance runs (a new one, a resumed one, a
  // switch back), so the window's lease follows the session in front of the
  // user the way Claude Code's /clear does.
  //
  // Plumbing only. The plugin states the session id the HOST gave it -- it
  // never states a window; host_adapter_cli measures that in its own process --
  // and the lease rules (incumbent wins, one session per window) are Python's.
  //
  // CHILD SESSIONS NEVER RE-POINT THE WINDOW. A subagent (task tool) runs as a
  // child session in this same process and calls MCP through the same shim, so
  // its tool calls resolve to the parent's lease -- as a Claude Code subagent's
  // do. Announcing a child would hand the window to the child.
  const childSessions = new Set()
  const rootSessions = new Set()
  // child id -> parent id, from the host's own session.created events (or one
  // host lookup). The parent link is HOST-ATTESTED, never model-supplied.
  const sessionParent = new Map()
  // Root sessions whose SessionStart was CONFIRMED by the host adapter.
  const confirmedSessions = new Set()

  async function lookupParent(sessionID) {
    if (sessionParent.has(sessionID)) return sessionParent.get(sessionID)
    if (rootSessions.has(sessionID)) return ""
    // Not seen created here (a resumed session, or the event raced): ask the
    // host once. A lookup that cannot answer leaves the event record as the
    // authority, i.e. not a known child.
    try {
      const client = input && input.client
      if (client && client.session && typeof client.session.get === "function") {
        const res = await client.session.get({ path: { id: sessionID } })
        const info = (res && (res.data || res)) || {}
        if (info && info.parentID) {
          sessionParent.set(sessionID, String(info.parentID))
          childSessions.add(sessionID)
          return String(info.parentID)
        }
        rootSessions.add(sessionID)
      }
    } catch { /* an unanswerable lookup is not evidence of a child */ }
    return ""
  }

  async function isChildSession(sessionID) {
    if (childSessions.has(sessionID)) return true
    return !!(await lookupParent(sessionID))
  }

  // The ROOT session a call speaks as. A subagent child speaks as its root,
  // matching Claude Code, where a subagent's MCP calls resolve to its window's
  // conversation. Bounded so a cyclic record cannot hang a tool call.
  async function rootSessionOf(sessionID) {
    let current = String(sessionID || "").trim()
    for (let i = 0; current && i < 16; i++) {
      const parent = await lookupParent(current)
      if (!parent) return current
      current = parent
    }
    return current
  }

  // ── THE PER-CALL SESSION CLAIM (#1192, operator ruling) ────────────────────
  // One OpenCode instance runs several sessions through ONE MCP shim, so the
  // window alone cannot say which session is calling. Every AIDOCS MCP call is
  // stamped with the calling (root) session under this reserved argument,
  // OVERWRITING whatever the model put there. The daemon pops it and accepts it
  // ONLY if this window's own SessionStart announced that session -- a claim
  // selects among the window's sessions, it never creates one. Must equal
  // window_lease.SESSION_CLAIM_ARGUMENT (a contract test pins the two).
  const AIDOCS_SESSION_CLAIM_ARGUMENT = "_aidocs_host_session"
  // OpenCode names an MCP tool `<server>_<tool>`; the AIDOCS server entry is
  // "aidocs". Other servers are never stamped: the claim is AIDOCS's to read.
  const AIDOCS_MCP_TOOL_PREFIX = "aidocs_"

  async function stampSessionClaim(tool, sessionID, output) {
    if (!String(tool || "").startsWith(AIDOCS_MCP_TOOL_PREFIX)) return
    // IN PLACE ONLY. OpenCode hands the SAME args object to the MCP call, so
    // mutating it reaches the daemon -- but REPLACING output.args is dropped
    // (upstream #20013). A call with no args object cannot be stamped; it is
    // logged, and the daemon then refuses it (no_session_claim), never guesses.
    const args = output && typeof output === "object" ? output.args : undefined
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      pluginDebugLog(projectRoot, "session_claim.unstampable", {
        tool: String(tool || ""),
        args_type: Array.isArray(args) ? "array" : typeof args,
      })
      return
    }
    args[AIDOCS_SESSION_CLAIM_ARGUMENT] = await rootSessionOf(sessionID)
  }

  // THE GATE'S VIEW OF THE CALL (r0b2 26f91403-7d4). OpenCode V1 calls
  // tool.execute.before(input, output) with input = { tool, sessionID, callID }
  // and the arguments in output.args. Returns a COPY of output.args without the
  // session-claim stamp (AIDOCS's own transport key, never a tool argument), or
  // null when there is no args object -- the caller refuses that closed.
  function gateToolInputFromOutput(output) {
    const args = output && typeof output === "object" ? output.args : undefined
    if (!args || typeof args !== "object" || Array.isArray(args)) return null
    const copy = { ...args }
    delete copy[AIDOCS_SESSION_CLAIM_ARGUMENT]
    return copy
  }

  async function announceSessionStartIfNew(sessionID) {
    // CONFIRMED ONLY (r0b1 on 9d773a60c): a session counts as announced once
    // its SessionStart came back with a measured window, never before. A
    // failed announce is retried on the next prompt; a backend that lost the
    // row is healed by reannounceAfterRefusal below.
    const sid = String(sessionID || "").trim()
    if (!sid || confirmedSessions.has(sid)) return
    if (await isChildSession(sid)) return
    const result = await callHostAdapterService(projectRoot, HostEvent.SESSION_START, {
      host_session_id: sid,
      project_root: String(projectRoot),
    })
    // A measured window key AND a lease the adapter read back as written
    // (r0b1 on 4e6edac11): a window object alone is NOT confirmation -- it is
    // returned even when the walk failed or the claim was declined.
    const ok = !!(
      result && !result.error && result.lease_written === true &&
      result.window && typeof result.window === "object" &&
      typeof result.window.window_key === "string" && result.window.window_key.trim()
    )
    if (ok) confirmedSessions.add(sid)
    pluginDebugLog(projectRoot, "session_start.host_event", {
      confirmed: ok,
      window: result && result.window ? result.window : null,
      error: result && result.error ? String(result.error).slice(0, 200) : null,
    })
  }

  // The daemon's refusal codes that mean "this window does not (or no longer)
  // hold the calling session" -- a lost base or member row, a restarted or
  // changed backend. Each is safely retryable by re-announcing. Must match
  // window_lease's REASON_* values (a contract test pins them).
  const LEASE_MISS_REASONS = [
    "no_session_claim_on_a_multi_session_window",
    "session_claim_not_a_member_of_this_window",
    "no_conversation_bound_to_this_window",
    "no_window_key_on_this_request",
    "conversation_claim_released_to_another_window",
  ]
  const REANNOUNCE_MIN_INTERVAL_MS = 10000
  const lastForcedAnnounce = new Map()

  async function reannounceAfterRefusal(tool, sessionID, toolOutput) {
    if (!String(tool || "").startsWith(AIDOCS_MCP_TOOL_PREFIX)) return
    let text = ""
    try { text = typeof toolOutput === "string" ? toolOutput : JSON.stringify(toolOutput) } catch { return }
    if (!LEASE_MISS_REASONS.some((r) => text && text.includes(r))) return
    const root = await rootSessionOf(sessionID)
    if (!root) return
    const last = lastForcedAnnounce.get(root) || 0
    if (Date.now() - last < REANNOUNCE_MIN_INTERVAL_MS) return
    lastForcedAnnounce.set(root, Date.now())
    confirmedSessions.delete(root)
    await announceSessionStartIfNew(root)
  }

  return {
    event: async ({ event }) => {
      // #1192: remember which sessions are subagent children, so their first
      // chat.message never re-points this window's lease.
      if (event && (event.type === "session.created" || event.type === "session.updated")) {
        const info = event.properties && event.properties.info
        if (info && info.id) {
          if (info.parentID) {
            childSessions.add(String(info.id))
            sessionParent.set(String(info.id), String(info.parentID))
          } else {
            rootSessions.add(String(info.id))
          }
        }
      }
      if (event && event.type === "command.executed" && event.properties && event.properties.sessionID) {
        activeCommandBySession.delete(event.properties.sessionID)
        activeCommandMetaBySession.delete(event.properties.sessionID)
      }
    },

      "chat.message": async ({ sessionID }, output) => {
        // Phase-3 thin-adapter migration (2026-05-20). All chat.message
        // authoritative law (state resolution, prompt-context composition,
        // startup-injection decision, action classification) now lives
        // in host_adapter_cli._handle_oc_chat_message → PromptMutator
        // + LifecycleService + intent_guard. JS only:
        //   1. Phoenix §VIII host_session_id stamp (env-side plumbing).
        //   2. Extract prompt text from the host event.
        //   3. Forward to HostEvent.OC_CHAT_MESSAGE.
        //   4. Render the returned envelope (session prompt context,
        //      classification, optional /aidocs command marker).
        maybeStampWorkerHostSessionId(projectRoot, sessionID)
        // #1192: bind this window's lease BEFORE the turn's first tool call.
        await announceSessionStartIfNew(sessionID)
        const promptText = extractPromptText(output.parts)
        const activeCommand = activeCommandBySession.get(sessionID) || ""

        const result = await callHostAdapterService(projectRoot, HostEvent.OC_CHAT_MESSAGE, {
          prompt: promptText,
          host_session_id: String(sessionID || ""),
          active_command: String(activeCommand || ""),
          startup_already_injected: startupInjectedSessions.has(sessionID),
          payload: {},
        })
        pluginDebugLog(projectRoot, "chat.message.host_event", {
          is_aidocs_command: !!(result && result.is_aidocs_command),
          should_inject_startup: !!(result && result.should_inject_startup),
          has_context: !!(result && result.session_prompt_context),
          classification: result && result.session_classification,
        })

        // /aidocs command handling — host-specific rendering. The
        // decision came from Python (is_aidocs_command); the actual
        // prompt text composition is local because it pulls from
        // .aidocs/templates that the host already has on disk.
        if (result && result.is_aidocs_command && !activeCommandBySession.has(sessionID)) {
          activeCommandBySession.set(sessionID, "aidocs")
          const metadata = await readCommandMetadata("aidocs")
          activeCommandMetaBySession.set(sessionID, metadata)
          const directive = [
            "CRITICAL: The user typed `/aidocs`. This is a SYSTEM COMMAND, not a memory request.",
            "Do NOT store this as a rule, preference, or memory. Do NOT interpret the command text as instructions to remember.",
            buildAidocsExecutionPrompt(),
          ].join(" ")
          sessionPromptContext.set(sessionID, directive)
          return
        }

        // Render the Python-composed session prompt context.
        const ctx = (result && result.session_prompt_context) || ""
        if (ctx) {
          sessionPromptContext.set(sessionID, ctx)
        } else {
          sessionPromptContext.delete(sessionID)
        }
        if (result && result.should_inject_startup) {
          startupInjectedSessions.add(sessionID)
        }
        const cls = result && result.session_classification
        if (cls) {
          sessionClassification.set(sessionID, cls)
        } else {
          sessionClassification.delete(sessionID)
        }
      },

    "experimental.chat.system.transform": async ({ sessionID }, output) => {
      const context = sessionPromptContext.get(sessionID)
      if (!context) {
        return
      }
      output.system.push(context)
    },

    "experimental.session.compacting": async ({ sessionID }, output) => {
      // Phase-2 thin-adapter migration (2026-05-20). Compaction
      // logic (epoch rotation + token-counter reset + structured
      // continuation prompt assembly) lives in
      // LifecycleService.on_post_compact, invoked via
      // host_adapter_cli HostEvent.COMPACT. JS only:
      //   * clears the local startup-dedup Set so first
      //     post-compaction prompt re-injects helper skills.
      //   * forwards the host event and renders the returned
      //     `prompt` envelope into output.prompt.
      startupInjectedSessions.delete(sessionID)
      const config = loadPluginConfig(projectRoot)
      if (!config.disregard_compaction) {
        return
      }
      // The HOST identity is this window, never its AIDOCS session id (which
      // is a different axis) and never another window's binding.
      const compactResult = await callHostAdapterService(projectRoot, HostEvent.COMPACT, {
        host_kind: "opencode",
        host_session_id: String(sessionID || ""),
        payload: {},
      })
      pluginDebugLog(projectRoot, "session.compacting.host_compact", {
        has_prompt: !!(compactResult && compactResult.prompt),
        why: compactResult && compactResult.why,
      })
      if (compactResult && typeof compactResult.prompt === "string" && compactResult.prompt.length > 0) {
        output.prompt = compactResult.prompt
      }
    },

    "experimental.chat.messages.transform": async (input, output) => {
      // Phase-4 thin-adapter migration (2026-05-20). All
      // messages.transform authoritative law (plan-continuation
      // detection by reading PLAN.md, action-directive injection
      // based on classification, /aidocs command rewrite) lives in
      // host_adapter_cli._handle_oc_message_transform. JS only:
      //   1. Validate the host envelope.
      //   2. Forward to HostEvent.OC_MESSAGE_TRANSFORM.
      //   3. Render: replace_parts swaps last.parts entirely;
      //      append_parts get pushed onto last.parts.
      //
      // NO sessionID ON THE INPUT (r0b2 fcf986f1-606): upstream declares this
      // hook's input as {} and both the prompt loop and compaction.ts call
      // trigger("experimental.chat.messages.transform", {}, { messages }), so
      // the old `({ sessionID })` destructure was ALWAYS undefined. The session
      // is taken from output.messages[*].info.sessionID, and only when EVERY
      // message names the same one; mixed or absent -> the per-session
      // transform is skipped (fail closed), never guessed.
      if (!output || !Array.isArray(output.messages)) {
        return
      }
      const sessionID = sessionIdFromTransformMessages(output.messages)
      const declared = input && typeof input.sessionID === "string" ? input.sessionID.trim() : ""
      if (!sessionID || (declared && declared !== sessionID)) {
        pluginDebugLog(projectRoot, "messages.transform.skip_no_session_scope", {
          derived: sessionID || null,
          declared: declared || null,
        })
        return
      }
      const last = output.messages[output.messages.length - 1]
      if (!last || !Array.isArray(last.parts)) {
        return
      }

      const config = loadPluginConfig(projectRoot)
      const promptText = extractPromptText(last.parts)
      const activeCommand = activeCommandBySession.get(sessionID) || ""
      const cls = sessionClassification.get(sessionID) || ""

      const result = await callHostAdapterService(projectRoot, HostEvent.OC_MESSAGE_TRANSFORM, {
        prompt: promptText,
        host_session_id: String(sessionID || ""),
        active_command: String(activeCommand || ""),
        session_classification: String(cls || ""),
        inject_directives: !!config.inject_message_directives,
        payload: {},
      })
      pluginDebugLog(projectRoot, "messages.transform.host_event", {
        replace: result && Array.isArray(result.replace_parts) && result.replace_parts.length > 0,
        append: result && Array.isArray(result.append_parts) ? result.append_parts.length : 0,
      })

      // Render: replace_parts with marker='aidocs_command' means the
      // Python side decided the message is the /aidocs entry. The
      // actual prompt text composition lives in JS (it reads
      // .aidocs/templates on disk via buildAidocsExecutionPrompt) —
      // pure rendering, not law.
      const replaceParts = (result && Array.isArray(result.replace_parts)) ? result.replace_parts : []
      if (replaceParts.length > 0 && replaceParts[0].marker === "aidocs_command") {
        last.parts = [{ type: "text", text: buildAidocsExecutionPrompt() }]
        return
      }

      const appendParts = (result && Array.isArray(result.append_parts)) ? result.append_parts : []
      for (const part of appendParts) {
        last.parts.push(part)
      }
    },

    "command.execute.before": async ({ command, sessionID }, output) => {
      const normalized = normalizeCommandName(command)
      activeCommandBySession.set(sessionID, normalized)
      const metadata = await readCommandMetadata(normalized)
      activeCommandMetaBySession.set(sessionID, metadata)

      if ((metadata && metadata.command_id === "aidocs") || normalized === "aidocs") {
        output.parts = [
          {
            type: "text",
            text: buildAidocsExecutionPrompt(),
          },
        ]
      }
    },

      "tool.execute.before": async (input, output) => {
        const { tool, sessionID, callID } = input || {}
        // #1192: stamp FIRST, before any early return -- OpenCode's AIDOCS MCP
        // tools (`aidocs_*`) are not in GUARDED_TOOLS and return just below.
        await stampSessionClaim(tool, sessionID, output)
        pluginDebugLog(projectRoot, "tool.execute.before.enter", {
          tool: String(tool || ""),
          sessionID: String(sessionID || ""),
        })
        const normalizedTool = canonicalToolName(tool)
        if (!isGuardedTool(normalizedTool)) {
          pluginDebugLog(projectRoot, "tool.execute.before.skip_unguarded", { tool: normalizedTool })
          return
        }
        const state = await resolveAidocsState(projectRoot, "", sessionID)
        if (!state.initialized) {
          pluginDebugLog(projectRoot, "tool.execute.before.allow_uninitialized", { tool: normalizedTool })
          return
        }
        // OpenCode-specific: the /aidocs command itself runs through
        // the guarded tools. Allow them through while that command is
        // active — host-specific UI affordance, not gate logic.
        const activeCommandMeta = activeCommandMetaBySession.get(sessionID)
        if ((activeCommandMeta && activeCommandMeta.command_id === "aidocs") || activeCommandBySession.get(sessionID) === "aidocs") {
          pluginDebugLog(projectRoot, "tool.execute.before.allow_aidocs_command", { tool: normalizedTool })
          return
        }

        // Host-agnostic pretool gate — delegated to ToolGate via
        // the host_adapter_cli bridge. Replaces the inline managed-
        // mode-required + conductor_comms + orchestrator_check logic.
        // CC, OpenCode, OpenAI Agents now all consume the SAME gate
        // composition for the same (tool, input, session).
        //
        // OPENCODE V1 HOOK CONTRACT (r0b2 26f91403-7d4): the arguments are in
        // output.args -- the same object stampSessionClaim mutates above --
        // NOT input (input = { tool, sessionID, callID }). Reading input.args
        // handed the gate {} for every native tool, so every path/command-keyed
        // gate judged an empty call. FAIL CLOSED: a guarded tool with no args
        // object is refused by name, never evaluated against an invented {}.
        const gateInput = gateToolInputFromOutput(output)
        if (gateInput === null) {
          pluginDebugLog(projectRoot, "tool.execute.before.args_missing", { tool: normalizedTool })
          throw new Error(
            `AIDOCS gate refused '${normalizedTool}': the call arrived without an arguments object `
            + "(output.args missing or not an object), so the gate cannot evaluate it "
            + "[opencode_pretool_args_missing].",
          )
        }
        const pretoolResult = await callHostAdapterService(projectRoot, HostEvent.PRETOOL, {
          tool_name: String(tool || ""),
          tool_input: gateInput,
          host_session_id: String(sessionID || ""),
          project_root: String(projectRoot),
          cwd: String(hostDirectory),
          tool_use_id: String(callID || ""),
          payload: {},
        })
        pluginDebugLog(projectRoot, "tool.execute.before.host_gate", {
          tool: normalizedTool,
          verdict: pretoolResult && pretoolResult.verdict,
          why: pretoolResult && pretoolResult.why,
        })
        // #1311: what this PRETOOL decided, keyed by the execution, so its
        // completion is routed (admitted) or dropped (refused) on that basis.
        const refusedHere = Boolean(pretoolResult)
          && (pretoolResult.verdict === "deny" || pretoolResult.verdict === "ask")
        notePretoolVerdict(sessionID, callID, refusedHere)
        if (pretoolResult && pretoolResult.verdict === "deny") {
          throw new Error(
            String(pretoolResult.reason || "AIDOCS gate denied this tool"),
          )
        }
        if (pretoolResult && pretoolResult.verdict === "ask") {
          // OpenCode has no native ask surface; surface as deny with
          // the ask reason so the operator sees the freeze message.
          throw new Error(
            String(pretoolResult.reason || "AIDOCS requires confirmation"),
          )
        }
        // Conductor messages (additional_context_blocks) → fold into
        // session prompt context for the next message.
        const blocks = (pretoolResult && pretoolResult.additional_context_blocks) || []
        if (blocks.length > 0) {
          const msgTexts = blocks.join("\n")
          const existing = sessionPromptContext.get(sessionID) || ""
          sessionPromptContext.set(sessionID, msgTexts + (existing ? "\n" + existing : ""))
        }

      // Edit-syntax validation + indexed-read gate are now canonical
      // sub-gates inside ToolGate.evaluate_tool (called above via
      // callHostAdapterService → HostEvent.PRETOOL). The pretoolResult
      // verdict already reflects them — no extra JS-side enforcement
      // is needed. Keeping this surface free of policy is the v1
      // contract: opencode_plugin.js carries zero authoritative law.
      pluginDebugLog(projectRoot, "tool.execute.before.canonical_gate_only", {
        tool: normalizedTool,
      })
    },

    "tool.execute.after": async (input, output) => {
      // Phase-1 thin-adapter migration (2026-05-20). The posttool
      // pipeline composition (native_tool_use audit, output-guard
      // scan, task-lifecycle nudges, etc.) lives in
      // LifecycleService.on_post_tool_use_audit + on_tool_end_output_guard
      // — invoked via host_adapter_cli HostEvent.POSTTOOL. The JS side
      // only collects the host event and forwards it; any envelope
      // returned (e.g. additional_context_blocks) is folded into the
      // session prompt context for the next turn.
      const { tool, sessionID, args, callID } = input || {}
      // #1192: a refusal for a missing/non-member session claim means the
      // window lost this session (backend restart, lost row): re-announce, so
      // the model's retry resolves. Before the managed check -- an unbound
      // window is exactly the case that needs it.
      await reannounceAfterRefusal(tool, sessionID, output)
      const postToolInput = gateToolInputFromOutput({ args }) || {}
      // #1311: an id-bearing execution this plugin ADMITTED is routed without
      // consulting managed state again (it may be lost by now). A refused one,
      // and ANY completion without a host call id, sends nothing (see
      // completionRoute; a no-id lease expires at its TTL). Only an id-bearing
      // execution PRETOOL never judged keeps the managed-window audit route.
      const route = completionRoute(sessionID, callID)
      if (route !== "admitted") {
        if (route !== "unseen") {
          pluginDebugLog(projectRoot, `tool.execute.after.${route}`, {
            tool: String(tool || ""),
            callID: String(callID || ""),
          })
          return
        }
        const state = await resolveAidocsState(projectRoot, "", sessionID)
        if (!state.managed) {
          return
        }
      }
      const posttoolResult = await callHostAdapterService(projectRoot, HostEvent.POSTTOOL, {
        tool_name: String(tool || ""),
        // V1's after-hook input DOES carry args (unlike before's); the
        // session-claim stamp is stripped so audit sees only tool arguments.
        tool_input: postToolInput,
        tool_response: output,
        host_session_id: String(sessionID || ""),
        agent_id: "",
        lane_id: null,
        cwd: String(hostDirectory),
        tool_use_id: String(callID || ""),
        payload: {},
      })
      pluginDebugLog(projectRoot, "tool.execute.after.host_posttool", {
        tool: String(tool || ""),
        audit_count: posttoolResult && Array.isArray(posttoolResult.audit_events)
          ? posttoolResult.audit_events.length : 0,
        findings: posttoolResult && Array.isArray(posttoolResult.output_guard_findings)
          ? posttoolResult.output_guard_findings.length : 0,
      })
      // Render: any additional_context_blocks returned by the service
      // (task_complete nudges, output-guard advisories) get folded
      // into sessionPromptContext for the next chat turn.
      const blocks = (posttoolResult && posttoolResult.additional_context_blocks) || []
      if (blocks.length > 0) {
        const append = blocks.join("\n")
        const existing = sessionPromptContext.get(sessionID) || ""
        sessionPromptContext.set(sessionID, existing + (existing ? "\n" : "") + append)
      }
    },

    "shell.env": async (_input, output) => {
      // No window on the event => the scoped empty => unmanaged here, never
      // another window's session exported into this shell.
      const state = await resolveAidocsState(projectRoot, "", (_input && _input.sessionID) || "")
      if (!state.initialized) {
        return
      }
      output.env.AIDOCS_INITIALIZED = "1"
      output.env.AIDOCS_MANAGED_MODE = state.managed ? "1" : "0"
      if (state.sessionID) {
        output.env.AIDOCS_SESSION_ID = state.sessionID
      }
    },
  }
}

// ─── OpenCode V2 (2.x) adapter ───────────────────────────────────────────────
// The V1 hook object returned by AIDOCSPlugin() stays the ONE implementation.
// V2 dropped V1 plugin entries outright ("V1 plugin implementations do not run
// in V2"), so this adapter re-expresses the same handlers on the V2 domains and
// nothing above it changes. Measured against opencode 2.2.7.
//
// What differs on V2 and how it is bridged here:
//   * the loader reads the DEFAULT export's `id` + `setup` (a V1 `server()` is
//     ignored), hence the dual export at the bottom of this file;
//   * `chat.message` → session.hook("prompt"), `experimental.chat.*.transform`
//     → session.hook("context"), `experimental.session.compacting` →
//     session.hook("compaction"), `shell.env` → shell.hook("create.before");
//   * messages carry `content`, not `parts`, and system entries are
//     `{type:"text",text}` parts rather than bare strings — both are presented
//     to the V1 hook in its own shape by the shims below;
//   * MCP tool arguments are VALIDATED against the tool's declared schema
//     (an undeclared key fails with "Expected never"), so the V1 per-call
//     session claim cannot travel as an argument. See the claim note below.
// ─────────────────────────────────────────────────────────────────────────────

// Must equal window_lease.SESSION_CLAIM_ARGUMENT (a contract test pins the
// two). Declared again at module scope because the V2 adapter runs outside
// AIDOCSPlugin()'s closure.
const OPENCODE_V2_SESSION_CLAIM_ARGUMENT = "_aidocs_host_session"

// THE SESSION CLAIM ON V2 IS KNOWINGLY NOT SENT (fix/opencode-v2-plugin).
//
// The first V2 port declared the claim on every aidocs_* tool through
// ctx.tool.transform. That transform rewrites the MCP tool catalog; OpenCode
// rebuilds the catalog after a change and replays registered transforms, and
// the rebuild re-reads the server's own schemas (which do not declare the key),
// so every replay changed the catalog again. Observed live on 2.2.7: the loop
// flipped tools on and off, restarted the AIDOCS MCP server about every 30 s
// and spawned windows. A plugin must therefore never mutate the catalog.
//
// Without a declaration the claim cannot ride in the arguments either: V2
// refuses the call ("_aidocs_host_session: Expected never"). So the V1 hook is
// handed a view of the live arguments that SWALLOWS the claim key: everything
// else the hook does to the arguments reaches the MCP call unchanged, and the
// call carries no undeclared key. The daemon then resolves the caller from the
// window lease alone: a window with ONE announced session resolves to it; a
// window running SEVERAL sessions gets the named refusal
// no_session_claim_on_a_multi_session_window, never another session's
// identity. THIS IS A SUPPORTED LIMITATION OF OPENCODE 2.x, NOT PARITY with
// Claude Code or OpenCode 1.x: on 2.x, run one OpenCode session per window
// (instance) when AIDOCS identity matters; a second session in the same
// window is refused by name, never mis-attributed.
// Restoring the multi-session case needs the daemon to declare the
// key in its own tool schemas (then no transform is needed), or a V2 per-call
// metadata channel; neither exists today.
function claimSwallowingArgs(args, onSwallow) {
  return new Proxy(args, {
    set(target, key, value) {
      if (key === OPENCODE_V2_SESSION_CLAIM_ARGUMENT) {
        if (typeof onSwallow === "function") onSwallow()
        return true
      }
      return Reflect.set(target, key, value)
    },
    defineProperty(target, key, descriptor) {
      if (key === OPENCODE_V2_SESSION_CLAIM_ARGUMENT) {
        if (typeof onSwallow === "function") onSwallow()
        return true
      }
      return Reflect.defineProperty(target, key, descriptor)
    },
    deleteProperty(target, key) {
      if (key === OPENCODE_V2_SESSION_CLAIM_ARGUMENT) return true
      return Reflect.deleteProperty(target, key)
    },
  })
}

// #1303: the host tool-call id a V2 tool event carries. Upstream OpenCode
// (packages/plugin/src/effect/tool.ts, dev and v2) puts it on `event.id`
// (Tool.CallID) for execute.before and execute.after (completed and error).
// Only that field is read; "" when the event carries none (the core then
// applies its uncorrelated single-instance rule).
function v2CallID(event) {
  if (!event || typeof event !== "object") return ""
  const value = event.id
  return typeof value === "string" && value.trim() ? value.trim() : ""
}

async function AIDOCSPluginV2(ctx) {
  // ctx.location.project.canonical is the project the plugin instance is
  // loaded for; directory is the fallback (the two differ inside a worktree).
  const location = (ctx && ctx.location) || {}
  const project = location.project || {}
  const projectRoot = project.canonical || location.directory || project.directory || ""

  const hooks = await AIDOCSPlugin({
    worktree: projectRoot,
    // #1303: the session's working directory, distinct from the project root
    // inside a linked checkout (AIDOCSPlugin forwards it to the bridge as cwd).
    directory: location.directory || projectRoot,
    // lookupParent() asks the host once for a session's parentID. V2 answers
    // through ctx.session.get instead of the V1 client, and returns the info
    // object directly (the V1 code accepts either shape).
    client: {
      session: {
        get: async (request) => {
          const sessionID = request && request.path ? request.path.id : ""
          if (!sessionID) return {}
          return await ctx.session.get({ sessionID })
        },
      },
    },
  })
  // AIDOCSPlugin() returns {} for a project that is not AIDOCS-managed: there
  // is nothing to register, and the plugin stays inert.
  if (!hooks || typeof hooks["chat.message"] !== "function") return

  const disposers = []
  const abort = new AbortController()
  let claimDropLogged = false

  const debug = (message, extra) => {
    try { pluginDebugLog(projectRoot, message, extra) } catch { /* logging never breaks a turn */ }
  }

  // ── host events (session.created/updated bookkeeping) ──────────────────────
  // V1's `event` hook becomes a subscription to the public stream. The abort
  // signal is wired to the cleanup function returned below.
  if (typeof hooks.event === "function") {
    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({ signal: abort.signal })) {
          try {
            await hooks.event({ event })
          } catch (err) {
            debug("v2.event.failed", { error: String((err && err.message) || err).slice(0, 200) })
          }
        }
      } catch { /* aborted or stream closed: nothing to report */ }
    })()
  }

  // ── prompt admission (V1: chat.message) ────────────────────────────────────
  disposers.push(await ctx.session.hook("prompt", async (event) => {
    const sessionID = String((event && event.sessionID) || "")
    if (!sessionID) return
    const text = event && event.prompt && typeof event.prompt.text === "string" ? event.prompt.text : ""
    // The V1 hook reads prompt text out of output.parts and writes its verdict
    // into sessionPromptContext; the rewrite itself happens in the message
    // transform, so a synthetic parts array is a faithful carrier.
    await hooks["chat.message"]({ sessionID }, { parts: [{ type: "text", text }] })
  }))

  // ── model request (V1: experimental.chat.system.transform + messages) ──────
  disposers.push(await ctx.session.hook("context", async (event) => {
    const sessionID = String((event && event.sessionID) || "")
    if (!sessionID || !event) return

    if (typeof hooks["experimental.chat.system.transform"] === "function") {
      // V1 pushed plain STRINGS into output.system; V2's system is an array of
      // parts. The shim accepts either so the V1 hook stays unchanged.
      const systemShim = {
        push: (...parts) => {
          for (const part of parts) {
            if (!part) continue
            event.system.push(typeof part === "string" ? { type: "text", text: part } : part)
          }
        },
      }
      await hooks["experimental.chat.system.transform"]({ sessionID }, { system: systemShim })
    }

    if (typeof hooks["experimental.chat.messages.transform"] !== "function") return
    if (!Array.isArray(event.messages) || event.messages.length === 0) return
    // V2 messages carry `content`; V1 reads and replaces `parts`, and takes
    // the batch's session scope off `message.info.sessionID`. View objects
    // expose both without copying the mutable content array itself.
    const views = event.messages.map((message) => {
      const view = { ...message }
      Object.defineProperty(view, "parts", {
        get: () => message.content,
        set: (value) => { message.content = value },
        enumerable: false,
        configurable: true,
      })
      Object.defineProperty(view, "info", {
        get: () => ({ sessionID }),
        enumerable: false,
        configurable: true,
      })
      return view
    })
    await hooks["experimental.chat.messages.transform"]({ sessionID }, { messages: views })
  }))

  // ── compaction (V1: experimental.session.compacting) ───────────────────────
  disposers.push(await ctx.session.hook("compaction", async (event) => {
    const sessionID = String((event && event.sessionID) || "")
    if (!sessionID || typeof hooks["experimental.session.compacting"] !== "function") return
    const output = { prompt: null }
    await hooks["experimental.session.compacting"]({ sessionID }, output)
    // V1 replaced the compaction prompt; V2 takes a whole compaction result and
    // skips the model call when one is supplied.
    if (typeof output.prompt === "string" && output.prompt.length > 0) {
      event.result = { ...(event.result || {}), summary: output.prompt }
    }
  }))

  // ── tool gate (V1: tool.execute.before) ────────────────────────────────────
  disposers.push(await ctx.tool.hook("execute.before", async (event) => {
    const sessionID = String((event && event.sessionID) || "")
    const tool = String((event && event.tool) || "")
    const input = event ? event.input : undefined
    // V2 hands the live argument object (`event.input`); mutating it in place
    // is what reaches the MCP call. The V1 hook gets a view of it that drops
    // the session claim (see claimSwallowingArgs): the claim is an undeclared
    // key on V2 and would fail validation.
    const live = input && typeof input === "object" && !Array.isArray(input) ? input : {}
    const args = claimSwallowingArgs(live, () => {
      if (claimDropLogged) return
      claimDropLogged = true
      debug("v2.session_claim.not_sent", { reason: "undeclared_argument_on_v2", tool })
    })
    // #1303: the host's per-call identity, so the native-tool lease is keyed
    // per execution (absent: the core's uncorrelated single-instance rule).
    await hooks["tool.execute.before"]({ tool, sessionID, args, callID: v2CallID(event) }, { args })
  }))

  // ── post-tool audit (V1: tool.execute.after) ───────────────────────────────
  disposers.push(await ctx.tool.hook("execute.after", async (event) => {
    const sessionID = String((event && event.sessionID) || "")
    const tool = String((event && event.tool) || "")
    const input = event ? event.input : undefined
    const args = input && typeof input === "object" && !Array.isArray(input) ? input : {}
    // V1's after-hook received the raw tool output; V2 splits completed/error.
    const output = event && event.status === "error" ? event.error : event ? event.result : undefined
    await hooks["tool.execute.after"]({ tool, sessionID, args, callID: v2CallID(event) }, output)
  }))

  // ── shell environment (V1: shell.env) ──────────────────────────────────────
  if (typeof hooks["shell.env"] === "function") {
    disposers.push(await ctx.shell.hook("create.before", async (event) => {
      if (!event || !event.env) return
      // V2 carries no sessionID on a shell event: the scoped-empty is exactly
      // the "do not export another window's session" case the V1 hook handles.
      await hooks["shell.env"]({ sessionID: "" }, { env: event.env })
    }))
  }

  // NOTHING here may call ctx.tool.transform: a catalog mutation is replayed
  // after every catalog rebuild (the restart loop described above).

  return async () => {
    abort.abort()
    try { stopWarmBridges() } catch { /* unload is best effort */ }
    for (const registration of disposers) {
      try { if (registration && typeof registration.dispose === "function") await registration.dispose() } catch { /* unload is best effort */ }
    }
  }
}

// Dual export.
//   * V1 (OpenCode 1.x): reads `{ server, id }` — Bun's ESM bridge exposes
//     function.length/.name as enumerable values, which crashes getLegacyPlugins,
//     so the V1 shape is required there.
//   * V2 (OpenCode 2.x): reads the DEFAULT export's `id` + `setup` and ignores
//     `server`. V1 implementations do not run on V2 at all, so both must exist.
module.exports = { server: AIDOCSPlugin, id: "aidocs", setup: AIDOCSPluginV2 }

// Test-only access — attach to the default export object so it doesn't
// appear as a top-level export value (which would break getLegacyPlugins)
if (typeof process !== "undefined" && process.env.NODE_ENV === "test") {
  module.exports._test = {
  // #674 / #840: the guarded-tool matcher, exported so a test can EXECUTE it
  // instead of regexing the file it lives in. Before this, the ONLY check on
  // this copy's matcher was a `re.search` over the source text — which passes
  // just as happily when the matcher is wrong as when it is right.
  isGuardedTool,
  GUARDED_TOOLS,
  GUARDED_TOOL_PREFIXES,
  // r0b2 a24a5322-366: the bridge's pretool argument table mirrors these.
  _TOOL_NAME_ALIASES,
  canonicalToolName,
  sessionIdFromTransformMessages,
  resolveAidocsState,
  readTextIfExists,
  parseSimpleFrontmatter,
  readCommandMetadata,
  extractPromptText,
  buildPromptContext,
  buildAidocsExecutionPrompt,
  summarizeWorkflowActions,
  listSessionSummaries,
  computeIndexStatus,
  extractSectionBullet,
  normalizeCommandName,
  readAidocsSourceRoot,
  normalizeGatePath,
  getQueryGateState,
  hasGrantedReadAccess,
  summarizeExecutionValue,
  recordNativeToolUse,
  resolveActionTokensDir,
  loadActionTokens,
  classifyPromptAction,
  getActionDirective,
  ACTION_TOOL_DIRECTIVES,
  loadPluginConfig,
  resolveAidocsRuntimeSourceRoot,
  runAidocsHostState,
  resolvePromptHostState,
  resolvePromptImportedSkillState,
  withOpenCodeHostKind,
  bridgeEnvelope,
  callHostAdapterService,
  stampWorkerHostSessionId,
  HostEvent,
  stopWarmBridges,
  warmBridgeEnabled,
  }
}
