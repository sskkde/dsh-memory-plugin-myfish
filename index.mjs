import { OpenVikingClient } from "./client.mjs";
import { resolveConfig } from "./config.mjs";
import { injectStartupProfile } from "./lifecycle.mjs";
import { mountOpenVikingMcp } from "./mcp.mjs";
import { OpenVikingRuntime } from "./runtime.mjs";
import { mountOpenVikingSkills } from "./skills.mjs";
import { guardVikingUri, noticeVikingUri } from "./uri-guard.mjs";
// DSH-my-fish R4 fork delta: the myfish Broker/capture/revocation layer (dormant without `input.myFish`).
import { createMyFishBroker, createBrokerClient } from "./src/myfish/access-view.mjs";
import { canonicalCapturePayload, canonicalSentPayload, captureEventId, classifyCapture, createCaptureDedup, reduceToDeliveryMetadata } from "./src/myfish/capture.mjs";
import { resolveMyFishActivation } from "./src/myfish/activation.mjs";
import { createAuthorityPermits } from "./src/myfish/permit.mjs";
import { createStrictAuthority, normalizeDynamicSubjectBinding, normalizeSubjectBinding } from "./src/myfish/strict-authority.mjs";
import { sentDecisionFromAuthority } from "./src/myfish/sent-decision.mjs";

export const name = "openviking-memory";
export const inject = ["agents", "sessions", "tools"];

export function apply(ctx, input = {}) {
  const config = resolveConfig(input);
  // R4 W1: without `input.myFish` the fork is byte-equivalent to upstream 0.5.24 — no broker, no gating.
  const activation = resolveMyFishActivation(input, ctx);
  const myFish = activation.active ? input.myFish : null;
  // Z1-B timing delta: a missing authority is not a permanent latch. The apply-time snapshot only decides the startup
  // log; the broker gate and the capture closures below re-resolve the authority per call, so a late-arriving
  // `myFishMemoryAuthority` promotes the plugin from health/status to full operation without a re-apply or restart.
  if (activation.active) {
    const detail = activation.authorityReady
      ? "memory broker fully active"
      : `fail-closed floor: only health/status until the authority is provided${activation.reason !== null ? ` (${activation.reason})` : ""}`;
    ctx.logger?.[activation.authorityReady ? "info" : "warn"]?.(
      "openviking-memory: myfish activation authority=%s; %s",
      activation.authorityReady ? "ready" : "missing",
      detail,
    );
  }
  if (activation.ledger !== null) {
    // The durable deny ledger is the OV-side authority for forget/restore; the SA Router keeps its own policy epoch.
    ctx.provide?.("openvikingMyFishRevocation", activation.ledger);
  }
  // Canonical-capture composition: trusted inbound markers and Outbox sent receipts come from the SA authority
  // (or explicit fixture predicates); the fork adds the closed shape check, dedup and delivery-metadata reduction.
  // R4 §6.2: the Router registers a durable binding per delivered real inbound and per assistant final. The canonical
  // payload replaces the Router-generated prompt with the verbatim user text; the provider never stores the wrapper.
  const canonicalInboundPayload = (event) => {
    const authority = activation.resolveAuthority?.() ?? null;
    if (authority === null || typeof authority?.capturePayload !== "function") return null;
    try {
      const canonical = authority.capturePayload(event);
      return canonical && typeof canonical.text === "string" && canonical.text !== "" ? canonical : null;
    } catch {
      return null;
    }
  };
  /**
   * The authority's raw `canonicalSent` answer. `captureReplay` needs the answer's aggregate `text` as well as the
   * closed sent/pending/denied mapping; `sentDecision` stays the string-only view of the same fact. The legacy
   * `isConfirmedSent`/`sentReceipt` predicate seam answers `{ ok: true }` with no text, preserving single-bubble
   * capture.
   */
  const sentAuthorityAnswer = (event, context = {}) => {
    const authority = activation.resolveAuthority?.() ?? null;
    if (authority !== null && typeof authority?.canonicalSent === "function") {
      try {
        return { authority, answer: authority.canonicalSent(event, context) };
      } catch {
        return { authority, answer: null };
      }
    }
    if (myFish?.authority?.isConfirmedSent?.(event) === true
      || activation.resolveAuthority?.()?.isConfirmedSent?.(event) === true
      || sentReceiptMatches(activation.resolveAuthority?.() ?? null, event)) {
      return { authority, answer: { ok: true } };
    }
    return { authority, answer: null };
  };
  /**
   * Assistant finals: the authority reports `sent` only once the unique Outbox holds a durable receipt for the intent
   * the final text was handed to. `pending` is the one deferrable state (the send may still be in flight); anything
   * else — drafts, unbound messages, failed/unknown sends — is denied and never queued.
   */
  const sentDecision = (event, context = {}) => {
    // rev5 (D1): the mapping is closed and exported (`sentDecisionFromAuthority`) so the dropped-vs-pending
    // distinction is testable without the host-only plugin deps. `SENT_DROPPED` — a binding whose Outbox intent
    // was durably dropped — is denied and never queued again; before the authority distinguished dropped from
    // pending, a stale dropped notice at the head of the pending queue returned the retryable refusal and
    // `replayPending` broke behind it forever.
    return sentDecisionFromAuthority(sentAuthorityAnswer(event, context).answer);
  };
  const captureAuthority = {
    // Production: only the authority's canonical payload admits a real inbound, so the stored body is the verbatim
    // user text. The explicit `myFish.authority` predicate is the fixture/test seam and never the production path.
    isTrustedInbound: (event) => canonicalInboundPayload(event) !== null
      || myFish?.authority?.isTrustedInbound?.(event) === true,
    isConfirmedSent: (event) => sentDecision(event) === "sent",
    sentDecision,
    memberIdForInbound: (event) => {
      const canonical = canonicalInboundPayload(event);
      return typeof canonical?.member_id === "string" ? canonical.member_id : "";
    },
  };
  const dedup = myFish ? createCaptureDedup() : null;
  /**
   * Re-check a deferred assistant capture on pending-queue replay; provenance is stripped before the wire.
   * Gated on live readiness: while the authority is missing the replay denies (nothing can have been deferred by an
   * absent authority anyway — `authorizeCapture` returns false, not "defer", on that path).
   */
  const captureReplay = ({ payload, sessionId }) => {
    if (!activation.isReady()) return "deny";
    const messageId = payload?.myfish_capture?.message_id;
    if (typeof messageId !== "string" || messageId === "") return "deny";
    const { answer } = sentAuthorityAnswer(
      { type: "assistant/message", data: { message: { id: messageId, role: "assistant" } } },
      { sessionId: payload?.myfish_capture?.dsh_session_id ?? null, replay: true },
    );
    const decision = sentDecisionFromAuthority(answer);
    if (decision === "sent") {
      dedup?.seen(`${sessionId}::${messageId}`);
      // docs #32: the authority's aggregate of the actually delivered (`sent`) bubbles; absent on legacy
      // single-bubble bindings, in which case the deferred payload keeps its own text.
      return {
        decision: "allow",
        text: typeof answer?.text === "string" && answer.text !== "" ? answer.text : undefined,
      };
    }
    return decision === "pending" ? "pending" : "deny";
  };
  // The wire identity the server will verify: trusted mode sends
  // X-OpenViking-User from `config.user` (shared/ov-http.mjs). In api_key mode
  // the key-to-user mapping is server-side only, so no subject can be proven.
  const verifiedSubjectOf = () => (
    config.authMode === "trusted" && config.sendIdentityHeaders === true
      && typeof config.user === "string" && config.user !== ""
      ? config.user
      : null
  );
  // R4/R5 closeout (package B): server-side permit acquisition. Enabled only
  // when the host input turns the admission feature on. The manager is built
  // even while the SA authority has not arrived yet: its authority resolver is
  // the live shape gate (`activation.resolveAuthority`), so a late registration
  // starts admitting without a re-apply or restart. Off by default — plain
  // deployments keep byte-identical upstream behavior.
  //
  // v2 strict mode is requested ONLY by the explicit deployment input
  // `myFish.authoritySubjectBinding`. A complete `ownerId` + `subject` pair is
  // the static lock. A subject-only declaration (ownerId omitted/empty) is the
  // dynamic mode: the owner is resolved per operation from the controlled
  // `authority().currentOwner()`, never inferred from environment/request/model.
  // Anything else leaves strict permits closed (no v1 fallback).
  const subjectBindingRequested = myFish?.authorityAdmission === true
    && myFish?.authoritySubjectBinding !== undefined;
  let subjectBinding = null;
  let subjectBindingMode = "none";
  if (subjectBindingRequested) {
    subjectBinding = normalizeSubjectBinding(myFish.authoritySubjectBinding);
    if (subjectBinding !== null) {
      subjectBindingMode = "static";
    } else {
      subjectBinding = normalizeDynamicSubjectBinding(myFish.authoritySubjectBinding);
      subjectBindingMode = subjectBinding !== null ? "dynamic" : "invalid";
    }
  }
  const authorityPermits = myFish?.authorityAdmission === true
    ? createAuthorityPermits({
        authority: () => activation.resolveAuthority?.() ?? null,
        verifiedSubject: verifiedSubjectOf,
        strictRequired: subjectBindingRequested,
        fetchJSON: null,
        now: myFish.now,
        log: (stage, data) => ctx?.logger?.debug?.(`myfish permit: ${stage} ${JSON.stringify(data ?? {})}`),
      })
    : null;
  // docs #60: the controlled owner-private forget path needs the single-leaf
  // `fs.delete` op. The activation gate's baked-in default list predates that
  // op, so mirror its live readiness/host-policy decision here: fs.delete is
  // admitted only while the authority-backed gate is ready and admits the
  // read/search/commit surfaces the controlled memory tools depend on. Every
  // other op — and any op the host policy excluded — keeps the exact gate.
  const baseBrokerAllowedOps = activation.allowedOpsGate;
  let brokerAllowedOps = baseBrokerAllowedOps;
  if (baseBrokerAllowedOps !== null && baseBrokerAllowedOps !== undefined) {
    const gated = new Set(baseBrokerAllowedOps);
    gated.has = op => (op === "fs.delete"
      ? baseBrokerAllowedOps.has("fs.delete")
        || (baseBrokerAllowedOps.has("read") && baseBrokerAllowedOps.has("search") && baseBrokerAllowedOps.has("commit"))
      : baseBrokerAllowedOps.has(op));
    brokerAllowedOps = gated;
  }
  const broker = myFish ? createMyFishBroker({
    // The live gate re-resolves the authority per `has`, so a late-arriving `myFishMemoryAuthority` expands the
    // broker's allowed ops without re-applying. Its contents mirror the host policy (or the broker defaults).
    policy: { ...(myFish.policy ?? {}), allowedOps: brokerAllowedOps },
    denyList: activation.ledger ?? myFish.denyList ?? null,
    authorizeCapture: (query) => {
      if (!activation.isReady()) return false;
      const { event, payload } = query;
      if (event !== undefined) {
        const decision = classifyCapture(event, captureAuthority, { sessionId: query.dshSessionId ?? null });
        if (decision === "pending") return "defer";
        if (decision === "denied") return false;
        const key = `${query.sessionId}::${captureEventId(event)}`;
        return !dedup.seen(key);
      }
      // Payload-only layer (direct addMessage, after the runtime's event gate): dedup on the serialized body.
      if (!payload || typeof payload !== "object") return false;
      const key = `payload::${query.sessionId}::${JSON.stringify(payload)}`;
      return !dedup.seen(key);
    },
    capturePayload: (query) => {
      if (!activation.isReady()) return null;
      const event = query.event;
      const assistantEvent = event?.type === "assistant/message"
        || event?.data?.message?.role === "assistant"
        || event?.data?.role === "assistant";
      if (assistantEvent) {
        // docs #32: a tool-only assistant final may carry no text of its own. The authority's canonicalSent returns the
        // aggregate text of the bubbles that were actually delivered (`sent`); without non-empty text there is nothing
        // to store, so the payload is left untouched (legacy single-bubble capture keeps its own text).
        const authority = activation.resolveAuthority?.() ?? null;
        if (authority === null || typeof authority.canonicalSent !== "function") return null;
        try {
          const decision = authority.canonicalSent(event, { sessionId: query.dshSessionId ?? null });
          if (decision?.ok === true && typeof decision.text === "string" && decision.text !== "") {
            return canonicalSentPayload(query.payload, decision);
          }
        } catch {
          return null;
        }
        return null;
      }
      return canonicalCapturePayload(query.payload, canonicalInboundPayload(event));
    },
    captureReplay,
    now: myFish.now,
    permits: authorityPermits,
  }) : null;
  const innerClient = new OpenVikingClient(config);
  const client = broker ? createBrokerClient(broker, innerClient) : innerClient;
  if (authorityPermits !== null) {
    // The 'authority' op stays inside the broker's allowed set only while the
    // admission feature is on; the permit manager itself issues through the
    // brokered client so every admission call passes the same view/deny gates.
    authorityPermits.attachBrokerClient(() => client);
  }
  // v2 strict authority: status/withdraw/admission all relay through the same
  // brokered client. Invalid bindings leave the manager strict-required but
  // unattached, which refuses every strict permit (fail closed).
  let strictAuthority = null;
  if (subjectBindingRequested) {
    if (subjectBinding === null) {
      ctx?.logger?.warn?.("openviking-memory: myFish.authoritySubjectBinding is invalid; strict memory permits are closed");
    } else {
      if (subjectBindingMode === "dynamic") {
        ctx?.logger?.info?.("openviking-memory: dynamic authority subject binding enabled; owner resolved from the controlled currentOwner()");
      }
      strictAuthority = createStrictAuthority({
        authority: () => activation.resolveAuthority?.() ?? null,
        binding: subjectBinding,
        verifiedSubject: verifiedSubjectOf,
        log: (stage, data) => ctx?.logger?.debug?.(`myfish authority: ${stage} ${JSON.stringify(data ?? {})}`),
      });
      strictAuthority.attachClient(() => client);
      authorityPermits.attachStrict(strictAuthority);
    }
  }
  const runtime = new OpenVikingRuntime(client, config, ctx.logger, cwd => (
    // Rebuild from the host input, not the config already merged for boot's cwd.
    // The shared loader preserves host/env precedence over workspace peers.
    resolveConfig(input, process.env, cwd).effectivePeer
  ), broker, {
    reduceToDeliveryMetadata,
    // The bounded pending drainer also drives the strict withdrawal relay,
    // independent of user reads. A failure only closes strict permits; the
    // next tick retries.
    authoritySync: strictAuthority === null ? null : () => strictAuthority.sync("drain"),
    resolveMemoryScope: sessionId => activation.resolveAuthority?.()?.memoryScopeOfSession?.(sessionId) ?? null,
    resolveMemberId: (_sessionId, event) => {
      try {
        return activation.resolveAuthority?.()?.capturePayload?.(event)?.member_id ?? "";
      } catch {
        return "";
      }
    },
    // Unified-console diagnostics: the runtime reports the deployment mode and
    // can consult the strict-v2 canonical source before attempting a profile
    // sync. `strictInputs` never throws; a missing authority is "not ready".
    control: {
      mode: myFish === null ? "upstream" : (subjectBindingRequested ? "myfish_strict_v2" : "myfish_standard"),
      strictEnabled: subjectBindingRequested,
      // Diagnostic only: the binding shape, never the owner id or subject
      // value. `invalid` means strict mode is on but no authority is attached
      // (every strict permit is refused).
      subjectBindingMode,
      strictInputs: async (dshSessionId) => {
        if (authorityPermits === null) return null;
        try {
          return await authorityPermits._inputsFor(dshSessionId, "maintenanceScopeInputsV2");
        } catch {
          return null;
        }
      },
    },
  });
  const skipMemory = session => (
    config.skipSubagentSessions && session?.header?.origin === "subagent"
  );
  // The unified console consumes `getControlSnapshot()`, not the raw hooks.
  // Keep the base snapshot's redaction contract and append one non-sensitive
  // enum so operators can distinguish static vs dynamic subject binding.
  // `authoritySubjectBinding` carries the explicit binding shape (the opaque
  // OV alias and, in static mode only, the configured ownerId) for the
  // host-side five-layer audit; neither value is a credential, and the console
  // memory DTO allowlists its own fields so this never reaches a browser.
  const authoritySubjectBinding = subjectBinding === null
    ? null
    : subjectBindingMode === "dynamic"
      ? { mode: "dynamic", subject: subjectBinding.subject }
      : { mode: "static", subject: subjectBinding.subject, ownerId: subjectBinding.ownerId };
  const baseControlSnapshot = runtime.getControlSnapshot.bind(runtime);
  runtime.getControlSnapshot = async () => ({
    ...(await baseControlSnapshot()),
    subjectBindingMode,
    authorityAdmission: myFish?.authorityAdmission === true,
    authoritySubjectBinding,
  });
  ctx.provide("openvikingMemory", runtime);
  ctx.effect(
    () => () => runtime.disposeAll(),
    "openvikingMemory.disposeAll()",
  );
  // The pending-queue drainer is the in-process recovery path: without it a
  // single transient write failure latches capture/commit until the next dsh
  // restart. Started here so every session shares one single-flight drainer.
  runtime.startDrainer();
  ctx.effect(
    () => () => runtime.stopDrainer(),
    "openvikingMemory.stopDrainer()",
  );

  // Per-agent startup: register the session's disposal commit, initialize the
  // OpenViking session, and inject the profile while the agent is still idle.
  // Runs at most once per agent, whichever DSH event reaches it.
  const started = new WeakSet();
  const startAgent = async (agent, signal) => {
    if (skipMemory(agent.session) || started.has(agent)) return false;
    started.add(agent);
    agent.ctx.effect(
      () => () => runtime.dispose(agent.session),
      "openvikingMemory.disposeSession()",
    );
    try {
      return await injectStartupProfile(agent, runtime, signal);
    } catch (error) {
      // A throw from a serial `agent/created` listener fails agent creation;
      // memory startup must never do that. pre-step retries profile delivery.
      runtime.log("startup_error", {
        error: error instanceof Error ? error.message : String(error),
      });
      return false;
    }
  };

  // DSH 0.1.7+ has no `agent/session-start`; startup is the serial
  // `agent/created` event with `{ agent, source, signal? }`, and AgentLoop holds
  // queued input until its listeners settle. DSH 0.1.0-rc.6 and 0.1.5 still
  // emit a composition-only `agent/created` with `{ agent }` only, followed by
  // `agent/session-start`, so a missing `source` leaves startup to that event.
  // The listener must resolve to undefined: any other value bails the serial
  // dispatch and skips the listeners registered after this one.
  ctx.on("agent/created", async ({ agent, source, signal }) => {
    if (source === undefined) return undefined;
    await untilAborted(startAgent(agent, signal), signal);
    return undefined;
  });
  ctx.on("agent/session-start", ({ agent }) => startAgent(agent));

  // prepend: downstream waterfall listeners run first, so this plugin sees
  // the final claimed batch and appends after every other contributor.
  // Profile + recall are independent after `next()`; run them concurrently so
  // the agent/pre-step waterfall (which currently gates user/message push in
  // dsh-agent-loop) spends less wall time (#4515).
  ctx.on("agent/pre-step", async ({ agent, messages, signal }, next) => {
    const decision = await next();
    if (skipMemory(agent.session)) return decision;
    if (decision.kind !== "enter" || signal.aborted) return decision;
    const [profile, recall] = await Promise.all([
      runtime.profileMessage(agent),
      runtime.recallMessage(agent, decision.messages),
    ]);
    if (signal.aborted) return decision;
    const additions = [profile, recall].filter(Boolean);
    return additions.length > 0
      ? { kind: "enter", messages: [...decision.messages, ...additions] }
      : decision;
  }, { prepend: true });

  ctx.on("session/event", (session, event) => {
    if (skipMemory(session)) return;
    runtime.capture(session, event);
    runtime.maybeCommit(session, event);
  });

  ctx.on("session/flush", async session => {
    if (skipMemory(session)) return;
    await runtime.flush(session);
  });

  ctx.on("tools/pre-execute", guardVikingUri);
  ctx.on("tools/post-execute", noticeVikingUri);

  // Mounted last, and deliberately not awaited: the bridge's apply blocks on
  // its first tools/list, so a server that accepts the connection but never
  // answers would otherwise hold up every registration above it.
  // R4 W1: under the broker the MCP bridge (a separate credentialed subprocess
  // that bypasses the in-process client) mounts only when the broker explicitly
  // allows it — fail-closed default is off.
  if (broker === null || broker.allowsMcp()) mountOpenVikingMcp(ctx, config);
  mountOpenVikingSkills(ctx);
}

/** True only when the authority's durable Outbox receipt for this event/message id is `sent`. */
function sentReceiptMatches(authority, event) {
  if (authority === null || typeof authority?.sentReceipt !== "function") return false;
  const id = event?.id ?? event?.data?.id;
  if (typeof id !== "string" || id === "") return false;
  try {
    return authority.sentReceipt(id)?.ok === true;
  } catch {
    return false;
  }
}

// Resolve when `promise` settles or `signal` aborts, whichever comes first. An
// abandoned initialization keeps running and is reused by the pre-step path.
function untilAborted(promise, signal) {
  if (!signal) return promise;
  if (signal.aborted) return Promise.resolve();
  return new Promise(resolve => {
    const onAbort = () => resolve();
    signal.addEventListener("abort", onAbort, { once: true });
    promise.finally(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    });
  });
}
