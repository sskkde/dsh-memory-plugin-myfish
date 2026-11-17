import { OpenVikingClient } from "./client.mjs";
import { resolveConfig } from "./config.mjs";
import { injectStartupProfile } from "./lifecycle.mjs";
import { mountOpenVikingMcp } from "./mcp.mjs";
import { OpenVikingRuntime } from "./runtime.mjs";
import { mountOpenVikingSkills } from "./skills.mjs";
import { guardVikingUri, noticeVikingUri } from "./uri-guard.mjs";
// DSH-my-fish R4 fork delta: the myfish Broker/capture/revocation layer (dormant without `input.myFish`).
import { createMyFishBroker, createBrokerClient } from "./src/myfish/access-view.mjs";
import { createCaptureDedup, isCanonicalCapture, reduceToDeliveryMetadata } from "./src/myfish/capture.mjs";

export const name = "openviking-memory";
export const inject = ["agents", "sessions", "tools"];

export function apply(ctx, input = {}) {
  const config = resolveConfig(input);
  // R4 W1: without `input.myFish` the fork is byte-equivalent to upstream 0.5.24 — no broker, no gating.
  const myFish = input.myFish ?? null;
  // Canonical-capture composition: the host supplies the authority predicates
  // (trusted inbound markers + Outbox sent receipts); the fork adds the closed
  // shape check, one-capture-per-event dedup and delivery-metadata reduction.
  const dedup = myFish ? createCaptureDedup() : null;
  const authorizeCapture = myFish
    ? (query) => {
        const { event, payload } = query;
        if (event !== undefined) {
          if (!isCanonicalCapture(event, myFish.authority ?? {})) return false;
          const key = `${query.sessionId}::${event?.id ?? event?.data?.id ?? ""}`;
          if (dedup.seen(key)) return false;
          return true;
        }
        // Payload-only layer (direct addMessage): dedup on the serialized body; never canonicalize drafts here.
        if (!payload || typeof payload !== "object") return false;
        const key = `payload::${query.sessionId}::${JSON.stringify(payload)}`;
        return !dedup.seen(key);
      }
    : undefined;
  const broker = myFish ? createMyFishBroker({ policy: myFish.policy ?? {}, denyList: myFish.denyList ?? null,
    authorizeCapture, now: myFish.now }) : null;
  const innerClient = new OpenVikingClient(config);
  const client = broker ? createBrokerClient(broker, innerClient) : innerClient;
  const runtime = new OpenVikingRuntime(client, config, ctx.logger, cwd => (
    // Rebuild from the host input, not the config already merged for boot's cwd.
    // The shared loader preserves host/env precedence over workspace peers.
    resolveConfig(input, process.env, cwd).effectivePeer
  ), broker, { reduceToDeliveryMetadata });
  const skipMemory = session => (
    config.skipSubagentSessions && session?.header?.origin === "subagent"
  );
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
