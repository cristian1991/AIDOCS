/**
 * Operator messaging, slice S1: the "Messages" page.
 *
 * The operator's own XAACP threads in the session in view, one thread's full
 * text, and compose to any actor of that session. The gate decides everything
 * that matters (the dashboard client, the grant, OWNER/ADMIN in the project's
 * org, being the session's bound operator, the exact-actor rule, idempotency;
 * claiming an unclaimed session is the org OWNER's alone, #1323 r2);
 * this page shows each answer honestly and keeps a refused send for Retry.
 *
 * Rules this file keeps:
 *  - every agent-written string (subject, body, response, ack body, nickname,
 *    rank, actor id) is rendered as plain React text in a pre-wrapped block:
 *    never HTML, never markdown, never a link;
 *  - every request captures the visit (project + session) it was made for, and
 *    an answer for an earlier visit is dropped, so one session's data is never
 *    shown under another;
 *  - a thread request is tied to the thread it was made for as well: an answer
 *    (success, error or its mark-read) for a thread no longer selected is dropped;
 *  - one client_message_id per compose attempt. The attempt (target, body, id)
 *    is frozen at submit and Retry resends exactly it; the box stays a separate
 *    draft, and a success clears the draft only if it still holds the sent text.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { MessagesSquare, RefreshCcw } from "lucide-react";
import {
  GateRefusalError,
  newClientMessageId,
  operatorClaim,
  operatorMarkRead,
  preDispatchRefusal,
  operatorRefusalCode,
  operatorRoster,
  operatorSend,
  operatorThread,
  operatorThreads,
  type OperatorGateAnswer,
  type OperatorMessage,
  type OperatorMessageState,
  type OperatorRosterActor,
  type OperatorThreadRow,
} from "./dashboardApi";
import { isGateProjectId } from "./settingsModel";

type Load<T> =
  | { s: "idle" }
  | { s: "loading" }
  | { s: "ready"; data: T; scope: string }
  | { s: "refused"; code: string; detail: string }
  | { s: "failed"; message: string };

/** One compose attempt, frozen at submit: Retry resends exactly this. */
type Attempt = { scope: string; target: string; body: string; cmid: string };

type Send =
  | { s: "editing" }
  | { s: "sending"; attempt: Attempt }
  | { s: "sent"; attempt: Attempt; messageId: string; targetActorId: string; duplicate: boolean }
  | { s: "refused"; attempt: Attempt; code: string; detail: string }
  | { s: "failed"; attempt: Attempt; message: string };

const SEAT_ROLES = ["conductor", "co_conductor"] as const;

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** A gate answer as a Load: ready (scoped to this visit) or refused. */
function asLoad<T>(res: OperatorGateAnswer, data: T, scope: string): Load<T> {
  if (res && res.ok) return { s: "ready", data, scope };
  return { s: "refused", code: operatorRefusalCode(res), detail: String(res?.remedy || res?._detail || "") };
}

/** A thrown read: a gate refusal keeps its code (so the page can offer the remedy). */
function asLoadFailure<T>(err: unknown): Load<T> {
  if (err instanceof GateRefusalError) return { s: "refused", code: err.refusal, detail: err.detail };
  return { s: "failed", message: errorText(err) };
}

/**
 * #1323: what a refusal means and what to do, when the gate did not say. The
 * gate's own detail/remedy wins; this only covers codes it answers bare.
 */
const REFUSAL_REMEDY: Record<string, string> = {
  no_project_selected:
    "the gate wants a selected project for this sign-in; reload the page, or select the project on the Projects page",
  no_session_selected: "select the session on the Projects page, then retry",
  "operator_unresolved:unresolved":
    "this session has no operator yet: the org owner presses \"Become this session's operator\" above the threads, or pair a local host session and approve it with \"Bind to me\"",
  claim_requires_org_owner:
    "only the org owner can claim this session; ask the org owner, or pair a local host session and approve it with \"Bind to me\"",
  "operator_unresolved:ambiguous": "more than one operator is bound to this session; revoke the extra binding",
  not_session_operator: "another user is this session's operator",
  dashboard_client_required: "operator messages are accepted only from the web dashboard sign-in",
  "insufficient_scope:xaacp_write": "this sign-in lacks the messaging grant; sign in again",
  org_admin_required: "only an OWNER/ADMIN of the project's org can do this",
  unauthenticated: "sign in to the gate again",
};

function remedyFor(code: string, detail: string): string {
  if (detail && detail !== code) return detail;
  return REFUSAL_REMEDY[code] || "";
}

/** An ok:false send answer whose delivery the gate itself could not decide. */
function undecidedSend(code: string): boolean {
  return /^append_failed:(transport_error|malformed)/.test(code);
}

function stateLabel(state: OperatorMessageState | undefined): string {
  if (!state || typeof state !== "object") return "";
  if (state.response && state.response !== "none") return String(state.response);
  if (state.lifecycle && state.lifecycle !== "open") return String(state.lifecycle);
  if (state.ack === "acked") return "acked";
  if (state.delivered) return "delivered";
  return "sent";
}

function when(ts: number | null | undefined): string {
  if (!ts) return "";
  try {
    return new Date(Number(ts) * 1000).toLocaleString();
  } catch {
    return "";
  }
}

function actorLabel(id: string, nickname?: string, rank?: string): string {
  const name = [rank, nickname].filter(Boolean).join(" ");
  return name ? `${name} (${id})` : id;
}

function Plain({ text, className = "" }: { text: string | null | undefined; className?: string }) {
  return <div className={`whitespace-pre-wrap break-words ${className}`}>{String(text ?? "")}</div>;
}

function Refusal({ code, detail, prefix = "Refused" }: { code: string; detail?: string; prefix?: string }) {
  const remedy = remedyFor(code, String(detail || ""));
  return (
    <div role="alert" className="min-w-0 break-words rounded-box border border-castle-deny/40 bg-castle-deny/10 px-3 py-2 text-xs text-castle-deny">
      {prefix}: <code className="break-all font-mono">{code}</code>
      {remedy ? <span className="ml-1">({remedy})</span> : null}
    </div>
  );
}

export function OperatorMessagesPage({
  projectId,
  sessionId,
}: {
  projectId: string | null;
  sessionId: string | null;
}) {
  const gateProject = !!projectId && isGateProjectId(projectId);
  const scope = gateProject && sessionId ? `${projectId}|${sessionId}` : "";

  // The visit: a new token whenever the scope changes; answers for an old one are dropped.
  const visit = useRef<{ scope: string }>({ scope });
  if (visit.current.scope !== scope) visit.current = { scope };

  const [threads, setThreads] = useState<Load<OperatorThreadRow[]>>({ s: "idle" });
  const [selected, setSelected] = useState<string>("");
  const [thread, setThread] = useState<Load<OperatorMessage[]>>({ s: "idle" });
  const [roster, setRoster] = useState<Load<OperatorRosterActor[]>>({ s: "idle" });
  const [nonce, setNonce] = useState(0);
  // #1323: the operator claim, and a counter that reloads the roster after it.
  const [claim, setClaim] = useState<
    { s: "idle" } | { s: "claiming" } | { s: "refused"; code: string; detail: string } | { s: "failed"; message: string }
  >({ s: "idle" });
  const [claims, setClaims] = useState(0);

  const [target, setTarget] = useState<string>("");
  const [body, setBody] = useState("");
  const [send, setSend] = useState<Send>({ s: "editing" });

  // The thread request in force; any other one's answers are stale.
  const threadReq = useRef<object | null>(null);
  // An attempt whose delivery is UNKNOWN (the response was lost; the server may
  // have stored it). Kept after "Stop tracking": sending the same target and
  // text again reuses its id, so the server dedups instead of storing a copy.
  const unresolved = useRef<Attempt | null>(null);

  // A different project or session: nothing typed or shown for the last one applies.
  useEffect(() => {
    threadReq.current = null;
    unresolved.current = null;
    setSelected("");
    setThread({ s: "idle" });
    setTarget("");
    setBody("");
    setSend({ s: "editing" });
    setClaim({ s: "idle" });
  }, [scope]);

  useEffect(() => {
    if (!scope || !projectId || !sessionId) {
      setThreads({ s: "idle" });
      return;
    }
    const mine = visit.current;
    setThreads({ s: "loading" });
    operatorThreads(projectId, sessionId, { limit: 50 })
      .then((res) => {
        if (visit.current !== mine) return;
        setThreads(asLoad(res, res.threads ?? [], scope));
      })
      .catch((err) => {
        if (visit.current === mine) setThreads(asLoadFailure(err));
      });
  }, [scope, projectId, sessionId, nonce]);

  useEffect(() => {
    if (!scope || !projectId || !sessionId) {
      setRoster({ s: "idle" });
      return;
    }
    const mine = visit.current;
    setRoster({ s: "loading" });
    operatorRoster(projectId, sessionId)
      .then((res) => {
        if (visit.current !== mine) return;
        setRoster(asLoad(res, res.actors ?? [], scope));
      })
      .catch((err) => {
        if (visit.current === mine) setRoster(asLoadFailure(err));
      });
  }, [scope, projectId, sessionId, claims]);

  const openThread = useCallback(
    (row: OperatorThreadRow) => {
      if (!projectId || !sessionId) return;
      const mine = visit.current;
      // A fresh token per request: tied to this visit AND this thread.
      const req = { thread: row.thread_id };
      threadReq.current = req;
      const current = () => visit.current === mine && threadReq.current === req;
      setSelected(row.thread_id);
      setThread({ s: "loading" });
      operatorThread(projectId, sessionId, { threadId: row.thread_id })
        .then((res) => {
          if (!current()) return;
          setThread(asLoad(res, res.messages ?? [], scope));
          // Opening a thread is the operator seeing it: mark the operator's
          // OWN read state for the rows the list called unread, then re-list.
          // Only for the thread still shown.
          if (res.ok && threads.s === "ready") {
            const unread = threads.data.filter((t) => t.thread_id === row.thread_id && t.unread).map((t) => t.id);
            if (unread.length) {
              operatorMarkRead(projectId, sessionId, unread)
                .then(() => {
                  if (current()) setNonce((n) => n + 1);
                })
                .catch(() => undefined);
            }
          }
        })
        .catch((err) => {
          if (current()) setThread(asLoadFailure(err));
        });
    },
    [projectId, sessionId, scope, threads],
  );

  /** Send ONE frozen attempt. Nothing here reads the live target or draft. */
  async function submit(attempt: Attempt) {
    if (!projectId || !sessionId || attempt.scope !== scope || !attempt.target || !attempt.body.trim()) return;
    const mine = visit.current;
    const sep = attempt.target.indexOf(":");
    const [kind, value] = [attempt.target.slice(0, sep), attempt.target.slice(sep + 1)];
    setSend({ s: "sending", attempt });
    try {
      const res = await operatorSend({
        projectId,
        sessionId,
        ...(kind === "role" ? { toRole: value } : { toActorId: value }),
        body: attempt.body,
        clientMessageId: attempt.cmid,
      });
      if (visit.current !== mine) return;
      if (res && res.ok) {
        if (unresolved.current?.cmid === attempt.cmid) unresolved.current = null;
        setSend({
          s: "sent",
          attempt,
          messageId: String(res.message_id || ""),
          targetActorId: String(res.target_actor_id || ""),
          duplicate: !!res.duplicate || res.status === "duplicate",
        });
        // Clear only the text that was actually sent; anything typed since stays.
        setBody((draft) => (draft === attempt.body ? "" : draft));
        setNonce((n) => n + 1);
      } else {
        const code = operatorRefusalCode(res);
        if (undecidedSend(code)) {
          // The gate could not tell whether the authority stored it.
          unresolved.current = attempt;
          setSend({ s: "failed", attempt, message: code });
        } else {
          // The attempt stays: Retry sends exactly it again.
          setSend({ s: "refused", attempt, code, detail: String(res?.remedy || res?._detail || "") });
        }
      }
    } catch (err) {
      if (visit.current !== mine) return;
      // #1323: a refusal made BEFORE dispatch delivered nothing: "Not sent".
      // Only a genuinely lost answer is "Delivery unknown".
      const definite = preDispatchRefusal(err);
      if (definite) {
        setSend({ s: "refused", attempt, code: definite.code, detail: definite.detail });
        return;
      }
      unresolved.current = attempt;
      setSend({ s: "failed", attempt, message: errorText(err) });
    }
  }

  /** #1323: become this session's operator (the gate asks to confirm first). */
  async function claimOperator() {
    if (!projectId || !sessionId) return;
    const mine = visit.current;
    setClaim({ s: "claiming" });
    try {
      const res = await operatorClaim(projectId, sessionId);
      if (visit.current !== mine) return;
      if (res && res.ok) {
        setClaim({ s: "idle" });
        setNonce((n) => n + 1);
        setClaims((n) => n + 1);
      } else {
        setClaim({ s: "refused", code: operatorRefusalCode(res), detail: String(res?._detail || "") });
      }
    } catch (err) {
      if (visit.current !== mine) return;
      if (err instanceof GateRefusalError) setClaim({ s: "refused", code: err.refusal, detail: err.detail });
      else setClaim({ s: "failed", message: errorText(err) });
    }
  }

  /** A new Send: the unresolved attempt's id when it is the same message. */
  function attemptFromDraft(): Attempt {
    const prior = unresolved.current;
    if (prior && prior.scope === scope && prior.target === target && prior.body === body) return prior;
    return { scope, target, body, cmid: newClientMessageId() };
  }

  const retryable = send.s === "refused" || send.s === "failed";
  const pendingAttempt = send.s === "refused" || send.s === "failed" ? send.attempt : null;
  const canSend =
    !!scope && !!target && !!body.trim() && send.s !== "sending" && !retryable;
  const ownerOnlyRefused = claim.s === "refused" && claim.code === "claim_requires_org_owner";

  const groups = useMemo(() => {
    if (roster.s !== "ready" || roster.scope !== scope) return [] as Array<[string, OperatorRosterActor[]]>;
    const by: Record<string, OperatorRosterActor[]> = {};
    for (const a of roster.data) {
      const key = a.role ? "seat" : a.actor_kind || "agent";
      (by[key] ||= []).push(a);
    }
    const order = ["seat", "conductor", "agent", "subagent"];
    return Object.entries(by).sort(
      ([a], [b]) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99) || a.localeCompare(b),
    );
  }, [roster, scope]);

  if (!gateProject) {
    return (
      <div className="page p-6 text-sm text-castle-mute">
        Messages works on a gate project: select a project served by the gate (WebAgent) to read and send
        operator messages.
      </div>
    );
  }
  if (!sessionId) {
    return <div className="page p-6 text-sm text-castle-mute">Select a session to see its messages.</div>;
  }

  const shownThreads = threads.s === "ready" && threads.scope === scope ? threads.data : [];
  const shownThread = thread.s === "ready" && thread.scope === scope ? thread.data : [];

  return (
    // S2: one column on phones/tablets (threads above the open thread), side
    // by side from lg. min-w-0 everywhere so long ids never widen the page.
    // (No legacy `.page` class: its display:grid overrode lg:flex-row, so the
    // two columns never sat side by side on desktop.)
    <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3 overflow-auto p-pad-2 md:p-pad-3 lg:flex-row">
      <section className="flex w-full min-w-0 flex-col gap-2 lg:w-80 lg:shrink-0" aria-label="threads">
        <div className="flex items-center gap-2">
          <MessagesSquare className="h-4 w-4 text-castle-info" />
          <h2 className="text-sm font-black uppercase tracking-widest text-slate-100">Threads</h2>
          <button
            type="button"
            onClick={() => setNonce((n) => n + 1)}
            className="ml-auto grid h-touch w-touch place-items-center rounded-box border border-castle-line text-castle-mute hover:text-slate-100 md:h-8 md:w-8"
            title="Reload"
            aria-label="Reload threads"
          >
            <RefreshCcw className="h-3.5 w-3.5" />
          </button>
        </div>
        {threads.s === "loading" && <div className="text-xs text-castle-mute">Loading threads...</div>}
        {threads.s === "refused" && <Refusal code={threads.code} detail={threads.detail} />}
        {threads.s === "refused" && threads.code === "operator_unresolved:unresolved" ? (
          <div className="flex flex-col gap-1">
            <button
              type="button"
              onClick={() => void claimOperator()}
              // #1323 r2: only the org OWNER may claim. Once the gate has said
              // this sign-in is not the owner, pressing again cannot succeed.
              disabled={claim.s === "claiming" || ownerOnlyRefused}
              className="min-h-touch rounded-box border border-castle-info/40 bg-castle-info/15 px-3 py-1.5 text-sm font-bold text-slate-100 hover:bg-castle-info/25 disabled:opacity-40 md:min-h-0"
            >
              {claim.s === "claiming" ? "Asking the gate..." : "Become this session's operator (org owner only)"}
            </button>
            <div className="text-[11px] text-castle-mute">
              Only the owner of this project's org can claim. Anyone else: ask the org owner, or pair a local host
              session and approve it with "Bind to me".
            </div>
            {claim.s === "refused" && <Refusal code={claim.code} detail={claim.detail} prefix="Not claimed" />}
            {claim.s === "failed" && <div role="alert" className="text-xs text-castle-deny">{claim.message}</div>}
          </div>
        ) : null}
        {threads.s === "failed" && <div role="alert" className="text-xs text-castle-deny">{threads.message}</div>}
        {threads.s === "ready" && shownThreads.length === 0 && (
          <div className="text-xs text-castle-mute">No messages yet in this session.</div>
        )}
        <ul className="flex flex-col gap-1">
          {shownThreads.map((row) => (
            <li key={row.id}>
              <button
                type="button"
                onClick={() => openThread(row)}
                className={`min-h-touch w-full rounded-box border px-3 py-2 text-left text-xs transition md:min-h-0 ${
                  selected === row.thread_id
                    ? "border-castle-info/50 bg-castle-info/10"
                    : "border-castle-line bg-black/20 hover:bg-black/30"
                }`}
              >
                <div className="flex items-center gap-2">
                  {row.unread ? (
                    <span aria-label="unread" className="h-2 w-2 shrink-0 rounded-full bg-castle-info" />
                  ) : null}
                  <span className="truncate font-semibold text-slate-100">{row.subject}</span>
                  <span className="ml-auto shrink-0 rounded border border-castle-line px-1.5 text-[10px] text-castle-mute">
                    {stateLabel(row.state)}
                  </span>
                </div>
                <div className="mt-0.5 flex gap-2 text-[11px] text-castle-mute">
                  <span className="truncate">
                    {actorLabel(row.counterpart_actor_id, row.counterpart_nickname, row.counterpart_rank)}
                  </span>
                  <span className="ml-auto shrink-0">{when(row.created_at)}</span>
                </div>
              </button>
            </li>
          ))}
        </ul>
      </section>

      <section className="flex min-w-0 flex-1 flex-col gap-3" aria-label="thread">
        <div className="min-w-0 flex-1 rounded-box border border-castle-line bg-black/20 p-pad-2">
          {thread.s === "idle" && <div className="text-xs text-castle-mute">Open a thread to read it.</div>}
          {thread.s === "loading" && <div className="text-xs text-castle-mute">Loading thread...</div>}
          {thread.s === "refused" && <Refusal code={thread.code} detail={thread.detail} />}
          {thread.s === "failed" && <div role="alert" className="text-xs text-castle-deny">{thread.message}</div>}
          <ol className="flex flex-col gap-3">
            {shownThread.map((m) => (
              <li key={m.id} className="min-w-0 break-words rounded-box border border-castle-line bg-castle-card/60 p-pad-2 text-xs">
                <div className="mb-1 flex flex-wrap items-center gap-2 text-[11px] text-castle-mute">
                  <span className="rounded border border-castle-line px-1.5 font-bold uppercase text-slate-100">
                    {m.origin || "agent"}
                  </span>
                  <span className="min-w-0 break-all">
                    <span className="font-mono">{m.sender_actor_id}</span> to{" "}
                    <span className="font-mono">{m.target_actor_id}</span>
                  </span>
                  <span className="ml-auto">{when(m.created_at)}</span>
                </div>
                <Plain text={m.subject} className="mb-1 font-semibold text-slate-100" />
                <Plain text={m.body} className="text-slate-200" />
                <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-castle-mute">
                  <span>sent {when(m.created_at)}</span>
                  {m.acked_at ? <span>acked {when(m.acked_at)}</span> : null}
                  {m.answered_at ? <span>decided {when(m.answered_at)}</span> : null}
                  <span>status: {m.status}</span>
                </div>
                {m.ack_body ? (
                  <div className="mt-2 border-l-2 border-castle-line pl-2">
                    <div className="text-[10px] uppercase text-castle-mute">ack</div>
                    <Plain text={m.ack_body} className="text-slate-200" />
                  </div>
                ) : null}
                {m.response ? (
                  <div className="mt-2 border-l-2 border-castle-allow/50 pl-2">
                    <div className="text-[10px] uppercase text-castle-mute">response</div>
                    <Plain text={m.response} className="text-slate-200" />
                  </div>
                ) : null}
              </li>
            ))}
          </ol>
        </div>

        <form
          className="flex min-w-0 flex-col gap-2 rounded-box border border-castle-line bg-black/20 p-pad-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (canSend) void submit(attemptFromDraft());
          }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-xs text-castle-mute" htmlFor="opmsg-target">
              To
            </label>
            <select
              id="opmsg-target"
              aria-label="send to"
              value={target}
              onChange={(e) => {
                setTarget(e.target.value);
                if (send.s === "sent") setSend({ s: "editing" });
              }}
              className="min-h-touch w-full min-w-0 flex-1 rounded-box border border-castle-line bg-black/30 px-2 py-1.5 text-base text-slate-100 sm:w-auto sm:min-w-[240px] md:min-h-0 md:text-xs"
            >
              <option value="">Choose who to message...</option>
              <optgroup label="seat (current holder)">
                {SEAT_ROLES.map((role) => (
                  <option key={role} value={`role:${role}`}>
                    {role.replace("_", "-")} seat
                  </option>
                ))}
              </optgroup>
              {groups.map(([kind, actors]) => (
                <optgroup key={kind} label={kind}>
                  {actors.map((a) => (
                    <option key={a.actor_id} value={`actor:${a.actor_id}`} disabled={!a.operator_sendable}>
                      {actorLabel(a.actor_id, a.nickname, a.rank)}
                      {!a.operator_sendable ? ` - ${a.operator_refusal}` : !a.addressable ? " - queued (not live)" : ""}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          </div>
          {roster.s === "refused" && <Refusal code={roster.code} detail={roster.detail} />}
          {roster.s === "failed" && <div className="text-xs text-castle-deny">{roster.message}</div>}
          <textarea
            aria-label="message body"
            value={body}
            onChange={(e) => {
              setBody(e.target.value);
              if (send.s === "sent") setSend({ s: "editing" });
            }}
            rows={3}
            placeholder="Write to the agent..."
            className="min-w-0 rounded-box border border-castle-line bg-black/30 px-2 py-1.5 text-base text-slate-100 placeholder:text-castle-mute md:text-sm"
          />
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="submit"
              disabled={!canSend}
              className="min-h-touch rounded-box border border-castle-allow/40 bg-castle-allow/15 px-4 py-1.5 text-sm font-bold text-slate-100 hover:bg-castle-allow/25 disabled:cursor-not-allowed disabled:opacity-40 md:min-h-0"
            >
              Send
            </button>
            {retryable ? (
              <>
                <button
                  type="button"
                  onClick={() => {
                    if (pendingAttempt) void submit(pendingAttempt);
                  }}
                  className="min-h-touch rounded-box border border-castle-warn/40 bg-castle-warn/15 px-3 py-1.5 text-sm font-bold text-slate-100 hover:bg-castle-warn/25 md:min-h-0"
                >
                  Retry
                </button>
                <button
                  type="button"
                  onClick={() => setSend({ s: "editing" })}
                  className="min-h-touch rounded-box border border-castle-line px-3 py-1.5 text-sm text-castle-mute hover:text-slate-100 md:min-h-0"
                >
                  {send.s === "refused" ? "Discard (not sent)" : "Stop tracking (may already be delivered)"}
                </button>
              </>
            ) : null}
            {send.s === "sending" && <span className="text-xs text-castle-mute">Sending...</span>}
            {send.s === "sent" && (
              <span className="text-xs text-castle-allow">
                {send.duplicate
                  ? `Already sent: this message went to ${send.targetActorId} (the first target is kept).`
                  : `Sent to ${send.targetActorId}.`}
              </span>
            )}
          </div>
          {send.s === "refused" && <Refusal code={send.code} detail={send.detail} prefix="Not sent" />}
          {send.s === "failed" && (
            <div role="alert" className="text-xs text-castle-deny">
              Delivery unknown ({send.message}). It may already have been delivered. Retry checks and reuses
              the original message.
            </div>
          )}
          {pendingAttempt ? (
            <div className="rounded-lg border border-castle-line px-2 py-1 text-[11px] text-castle-mute">
              <div>
                Retry resends the message as first submitted, to{" "}
                <span className="font-mono">{pendingAttempt.target.slice(pendingAttempt.target.indexOf(":") + 1)}</span>:
              </div>
              <Plain text={pendingAttempt.body} className="text-slate-300" />
            </div>
          ) : null}
        </form>
      </section>
    </div>
  );
}
