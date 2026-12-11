/**
 * R4 W1 regression: the assistant-final capture chain must commit a turn even
 * when `turn/end` arrived while a deferred assistant capture was still in the
 * pending queue.
 *
 * Product bug (batch r4r5-20261126T120338Z-ae0a2667): `maybeCommit` returns
 * early while `state.hasPendingWrites`; after the authorized replay later
 * writes the assistant message nothing re-evaluates the commit, so the memory
 * is never extracted until the next turn — and `dispose` is already too late
 * (SA authority torn down -> MYFISH_VIEW_DENIED).
 *
 * The fix records the owed commit (Session id + exact scope snapshot + the
 * ORIGINAL threshold) when `turn/end` skips, and after a replay that leaves the
 * queue empty re-checks the live authority, the Session generation proxy (the
 * scope snapshot) and the threshold before committing exactly once.
 *
 * Covered here (ISOLATED/MOCK: recording inner client, variable Outbox receipt):
 *   1. sent later than turn/end -> one authorized write, then exactly one commit;
 *   2. provider outage -> ordered replay of user+assistant, then one commit;
 *   3. duplicate triggers / process restart -> no second write, no unearned commit;
 *   4. original threshold: below -> no commit; a later turn at/above -> one commit;
 *   5. revocation / audience change before replay -> no commit, entry held;
 *   6. a queue entry without provenance never unlocks a commit;
 *   7. the direct (no pending) turn/end path still commits as before.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OpenVikingRuntime } from "../runtime.mjs";
import { resolveConfig } from "../config.mjs";
import { createMyFishBroker, createBrokerClient } from "../src/myfish/access-view.mjs";
import { deriveDshSessionId } from "../session-id.mjs";

const OWNER_SCOPE = Object.freeze({ kind: "scoped", allow_self: true, peer_ids: Object.freeze([]) });
const GROUP_SCOPE = Object.freeze({ kind: "scoped", allow_self: false, peer_ids: Object.freeze(["qq-group-20001"]) });
const SESSION_ID = "sess-w1-commit";

function userEvent(id, text = "隔离用户消息") {
  return { type: "user/message", data: { id, role: "user", source: { kind: "user" }, content: [{ type: "text", text }] } };
}
function assistantEvent(id, text = "隔离助手最终回复") {
  return {
    type: "assistant/message",
    data: { message: { id, role: "assistant", content: [{ type: "text", text }], source: { kind: "model" } } },
  };
}

async function waitFor(fn, timeoutMs = 4000, intervalMs = 10) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    const value = await fn();
    if (value) return value;
    last = value;
    await new Promise(resolve => setTimeout(resolve, intervalMs));
  }
  throw new Error(`TIMEOUT: ${String(last)}`);
}

function pendingJson(dir) {
  try { return readdirSync(dir).filter(name => name.endsWith(".json")); } catch { return []; }
}

function recordingInner() {
  const calls = [];
  const bodies = [];
  const commitOptions = [];
  const inner = {
    connected: true,
    config: {},
    pendingTokens: 0,
    failAddMessage: null,
    calls,
    bodies,
    commitOptions,
    async healthResult() { calls.push("health"); return { ok: true, status: 200 }; },
    async ensureSessionResult(id) { calls.push(`ensure:${id}`); return { ok: true, status: 200, result: {} }; },
    async getSession(id) {
      calls.push(`meta:${id}`);
      // OpenVikingClient.getSession already unwraps `result`; the fake stands in
      // for that client, not for the HTTP layer.
      return { pending_tokens: inner.pendingTokens };
    },
    async addMessage(id, payload) {
      calls.push(`message:${id}`);
      if (inner.failAddMessage !== null) return inner.failAddMessage;
      bodies.push(JSON.stringify(payload));
      return { ok: true, status: 200, result: {} };
    },
    async commitSession(id, _peer, options) {
      calls.push(`commit:${id}`);
      commitOptions.push(options ?? {});
      return { ok: true, status: 200, result: { status: "committed", trace_id: "trace-1" } };
    },
    async fetchJSON(path, init) {
      calls.push(`fetch:${init?.method ?? "GET"}:${path}`);
      bodies.push(String(init?.body ?? ""));
      return { ok: true, status: 200, result: {} };
    },
  };
  return inner;
}

function createScenario({ tokenThreshold = 1000, pendingTokens = 5000, turnThreshold } = {}) {
  const root = mkdtempSync(join(tmpdir(), "myfish-owed-"));
  const pendingDir = join(root, "pending");
  const previousDir = process.env.OPENVIKING_PENDING_DIR;
  const previousDelay = process.env.OPENVIKING_DEFERRED_REPLAY_MS;
  process.env.OPENVIKING_PENDING_DIR = pendingDir;
  // Keep the bounded deferred timer out of the way: these tests drive replay
  // explicitly, and a stray timer would only add nondeterminism.
  process.env.OPENVIKING_DEFERRED_REPLAY_MS = "600000";

  let sent = false;
  let scope = OWNER_SCOPE;
  const logs = [];
  const inner = recordingInner();
  inner.pendingTokens = pendingTokens;
  // A fresh duplicate-detection set per scenario: the fixture broker below is
  // only the capture/replay decision seam, exactly as index.mjs wires it.
  const seen = new Set();
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    authorizeCapture: (query) => {
      // Payload-only layer (direct addMessage): the runtime already ran the
      // event gate, so admit here exactly as the composition root does.
      if (query?.event === undefined) return true;
      const event = query.event;
      if (event?.type === "assistant/message") {
        if (!sent) return "defer";
        const id = event.data?.message?.id;
        const key = `${query.sessionId}::${id}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      }
      return true;
    },
    captureReplay: ({ payload }) => {
      const messageId = payload?.myfish_capture?.message_id;
      if (typeof messageId !== "string" || messageId === "") return "deny";
      return sent ? "allow" : "pending";
    },
  });
  const client = createBrokerClient(broker, inner);
  const config = { ...resolveConfig({}), commitTokenThreshold: tokenThreshold };
  if (turnThreshold !== undefined) config.commitTurnThreshold = turnThreshold;
  const runtime = new OpenVikingRuntime(
    client,
    config,
    { debug: line => logs.push(String(line)), warn: () => {}, error: () => {} },
    () => ({ peerId: "peer-1" }),
    broker,
    { resolveMemoryScope: () => scope },
  );
  const session = { id: SESSION_ID };
  return {
    root,
    pendingDir,
    inner,
    runtime,
    session,
    logs,
    ovSessionId: deriveDshSessionId(SESSION_ID),
    setSent(value) { sent = value; },
    setScope(value) { scope = value; },
    flush: () => runtime.flush(session),
    cleanup() {
      if (previousDir === undefined) delete process.env.OPENVIKING_PENDING_DIR;
      else process.env.OPENVIKING_PENDING_DIR = previousDir;
      if (previousDelay === undefined) delete process.env.OPENVIKING_DEFERRED_REPLAY_MS;
      else process.env.OPENVIKING_DEFERRED_REPLAY_MS = previousDelay;
      rmSync(root, { recursive: true, force: true });
    },
  };
}

function posts(scenario) {
  return scenario.inner.calls.filter(call => /^fetch:POST:\/api\/v1\/sessions\/.*\/messages$/u.test(call));
}
function commits(scenario) {
  return scenario.inner.calls.filter(call => call.startsWith("commit:"));
}
function directMessages(scenario) {
  return scenario.inner.calls.filter(call => call.startsWith("message:"));
}
function commitIndex(scenario) {
  return scenario.inner.calls.findIndex(call => call.startsWith("commit:"));
}
function lastPostIndex(scenario) {
  return scenario.inner.calls.reduce((latest, call, index) => (
    /^fetch:POST:\/api\/v1\/sessions\/.*\/messages$/u.test(call) ? index : latest
  ), -1);
}

async function deferAssistant(scenario, id = "msg-a1", expected = 1) {
  scenario.runtime.capture(scenario.session, assistantEvent(id));
  await waitFor(() => pendingJson(scenario.pendingDir).length === expected);
}

test("sent later than turn/end: the authorized replay lands once, then exactly one commit follows", async () => {
  const scenario = createScenario();
  try {
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    await scenario.flush();
    assert.equal(directMessages(scenario).length, 1, "user capture is written synchronously");

    await deferAssistant(scenario, "msg-a1");
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "turn/end must not commit while the assistant capture is queued");
    assert.ok(scenario.logs.some(line => line.includes("commit_owed")), "the owed commit is recorded");

    // Replay while the Outbox receipt is still pending: the item stays queued and
    // nothing reaches the provider.
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await scenario.flush();
    assert.equal(posts(scenario).length, 0);
    assert.equal(commits(scenario).length, 0);
    assert.equal(pendingJson(scenario.pendingDir).length, 1);

    scenario.setSent(true);
    scenario.inner.pendingTokens = 5000;
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await waitFor(() => commits(scenario).length === 1);

    assert.equal(posts(scenario).length, 1, "exactly one authorized assistant write");
    assert.equal(pendingJson(scenario.pendingDir).length, 0, "the pending entry drained");
    assert.equal(directMessages(scenario).length, 1, "no duplicate user capture");
    assert.ok(lastPostIndex(scenario) !== -1 && commitIndex(scenario) > lastPostIndex(scenario),
      "the commit runs only after the replay landed");
    const assistantBody = JSON.parse(scenario.inner.bodies.filter(body => body.includes("assistant")).at(-1));
    assert.equal(assistantBody.myfish_capture, undefined, "internal provenance never reaches the provider");
    assert.equal(assistantBody.parts[0].text, "隔离助手最终回复");
    const commitOptions = scenario.inner.commitOptions.at(-1);
    assert.deepEqual(commitOptions.memoryPolicy, { self: { enabled: true }, peer: { enabled: false } },
      "the commit carries the verified current scope policy");

    // A repeated trigger after the commit must not commit again.
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "a second replay does not earn a second commit");
  } finally {
    scenario.cleanup();
  }
});

test("provider outage recovery: ordered replay of user then assistant, then one commit", async () => {
  const scenario = createScenario();
  try {
    scenario.inner.failAddMessage = { ok: false, status: 503, error: { code: "UNAVAILABLE" } };
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    await scenario.flush();
    assert.equal(pendingJson(scenario.pendingDir).length, 1, "the failed user write is queued");

    await deferAssistant(scenario, "msg-a1", 2);
    assert.equal(pendingJson(scenario.pendingDir).length, 2);
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0);

    scenario.inner.failAddMessage = null;
    scenario.setSent(true);
    scenario.inner.pendingTokens = 5000;
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await waitFor(() => commits(scenario).length === 1);

    assert.equal(posts(scenario).length, 2, "both queued writes replayed");
    assert.equal(pendingJson(scenario.pendingDir).length, 0);
    const replayBodies = scenario.inner.bodies.filter(body => body.includes('"parts"'));
    assert.equal(JSON.parse(replayBodies[0]).role, "user", "createdAt order keeps the user write first");
    assert.equal(JSON.parse(replayBodies[1]).role, "assistant");
    assert.equal(commits(scenario).length, 1);
    assert.ok(commitIndex(scenario) > lastPostIndex(scenario));
  } finally {
    scenario.cleanup();
  }
});

test("duplicate replay triggers never duplicate the write or the commit", async () => {
  const scenario = createScenario();
  try {
    await deferAssistant(scenario, "msg-a1");
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    scenario.setSent(true);
    scenario.inner.pendingTokens = 5000;

    await Promise.all([
      scenario.runtime.replayPendingQueue({ consumeRetries: false }),
      scenario.runtime.replayPendingQueue({ consumeRetries: false }),
    ]);
    await waitFor(() => commits(scenario).length === 1);
    await scenario.flush();
    assert.equal(posts(scenario).length, 1, "the atomic claim lets exactly one replay write");
    assert.equal(commits(scenario).length, 1, "one owed commit, one commit call");
  } finally {
    scenario.cleanup();
  }
});

test("process restart: a replayed capture is never written twice and earns no unrecorded commit", async () => {
  const scenario = createScenario();
  const secondRoots = [];
  try {
    await deferAssistant(scenario, "msg-a1");
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0);

    // A restarted host replays the same pending directory; the in-memory owed
    // marker is gone, so the replay must not fabricate a commit.
    scenario.setSent(true);
    const inner2 = recordingInner();
    inner2.pendingTokens = 5000;
    const broker2 = createMyFishBroker({
      policy: {},
      denyList: null,
      authorizeCapture: (query) => query?.event === undefined,
      captureReplay: () => "allow",
    });
    const runtime2 = new OpenVikingRuntime(
      createBrokerClient(broker2, inner2),
      { ...resolveConfig({}), commitTokenThreshold: 1000 },
      { debug: () => {}, warn: () => {}, error: () => {} },
      () => ({ peerId: "peer-1" }),
      broker2,
      { resolveMemoryScope: () => OWNER_SCOPE },
    );
    secondRoots.push(runtime2);
    await runtime2.replayPendingQueue({ consumeRetries: false });
    assert.equal(inner2.calls.filter(call => call.startsWith("commit:")).length, 0,
      "no commit is fabricated after a restart");
    assert.equal(inner2.calls.filter(call => /^fetch:POST:.*\/messages$/u.test(call)).length, 1,
      "the queued assistant capture is written exactly once");

    // The next turn's own turn/end remains the ordinary commit trigger.
    runtime2.maybeCommit({ id: SESSION_ID }, { type: "turn/end" });
    await waitFor(() => inner2.calls.filter(call => call.startsWith("commit:")).length === 1);
    assert.equal(inner2.calls.filter(call => /^fetch:POST:.*\/messages$/u.test(call)).length, 1,
      "the later turn does not re-write the already replayed capture");
  } finally {
    for (const runtime of secondRoots) runtime.stopDrainer();
    scenario.cleanup();
  }
});

test("the ORIGINAL threshold decides: below it no commit, at it exactly one", async () => {
  const scenario = createScenario({ tokenThreshold: 1000, pendingTokens: 500 });
  try {
    await deferAssistant(scenario, "msg-a1");
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    scenario.setSent(true);
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await scenario.flush();
    assert.equal(posts(scenario).length, 1, "the replay itself is authorized and lands");
    assert.equal(commits(scenario).length, 0, "500 < 1000: no commit and the owed commit is cleared");
    assert.ok(scenario.logs.some(line => line.includes("commit_skipped_threshold")));

    // Waiting/replaying again must not turn the below-threshold turn into a commit.
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(commits(scenario).length, 0);

    // A later turn that meets the threshold commits normally.
    scenario.inner.pendingTokens = 1000;
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await waitFor(() => commits(scenario).length === 1);
  } finally {
    scenario.cleanup();
  }
});

test("revocation or an audience change before replay closes the commit path and keeps the entry held", async () => {
  const scenario = createScenario();
  try {
    await deferAssistant(scenario, "msg-a1");
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0);

    scenario.setScope(null); // SA authority disappeared: fail-closed revocation
    scenario.setSent(true);
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await scenario.flush();
    assert.equal(posts(scenario).length, 0, "no write under a revoked scope");
    assert.equal(commits(scenario).length, 0, "no commit under a revoked scope");
    assert.equal(pendingJson(scenario.pendingDir).length, 1, "the entry stays held, never retry-burned");
    assert.ok(scenario.logs.some(line => line.includes("commit_owed_dropped")));

    // A different audience is a different generation for this Session: the replay
    // gate holds the entry and the owed commit must not use the new scope.
    scenario.setScope(GROUP_SCOPE);
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await scenario.flush();
    assert.equal(posts(scenario).length, 0);
    assert.equal(commits(scenario).length, 0);
    assert.equal(pendingJson(scenario.pendingDir).length, 1);
  } finally {
    scenario.cleanup();
  }
});

test("a queue entry without provenance is held/quarantined and never replays, but does not block the owed commit", async () => {
  const scenario = createScenario();
  try {
    // Latch this Session by a real retryable write failure, then add an
    // unrelated legacy entry. The legacy entry can never be replayed
    // (fail-closed) and is quarantined; it must not remain a pending write that
    // holds the owed commit forever.
    scenario.inner.failAddMessage = { ok: false, status: 503, error: { code: "UNAVAILABLE" } };
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    await scenario.flush();
    mkdirSync(scenario.pendingDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(scenario.pendingDir, "legacy-no-provenance.json"), JSON.stringify({
      type: "addMessage",
      sessionId: scenario.ovSessionId,
      payload: { role: "user", parts: [{ type: "text", text: "LEGACY-NO-PROVENANCE" }] },
      createdAt: Date.now() + 10,
      retries: 0,
      dedupKey: "legacy-no-provenance",
    }), { mode: 0o600 });
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    scenario.inner.failAddMessage = null;
    scenario.setSent(true);
    scenario.inner.pendingTokens = 5000;
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await scenario.flush();
    assert.equal(posts(scenario).length, 1, "the Session's own authorized write replays");
    assert.equal(commits(scenario).length, 1, "the held entry does not block the owed commit");
    assert.equal(pendingJson(scenario.pendingDir).length, 0, "the unprovenanced entry is out of the replay queue");
    assert.equal(readdirSync(join(scenario.pendingDir, "quarantine")).length, 1, "the held entry is kept for evidence");
  } finally {
    scenario.cleanup();
  }
});

test("a turn/end with no pending writes still commits immediately (unchanged path)", async () => {
  const scenario = createScenario({ tokenThreshold: 1000, pendingTokens: 5000 });
  try {
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    await scenario.flush();
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await waitFor(() => commits(scenario).length === 1);
    assert.equal(posts(scenario).length, 0);
    assert.equal(commits(scenario).length, 1);
  } finally {
    scenario.cleanup();
  }
});

test("an owed commit is swept on a drain tick even when the pending queue is already empty", async () => {
  const scenario = createScenario({ pendingTokens: 1500 });
  try {
    scenario.runtime.capture(scenario.session, userEvent("msg-u-drain"));
    await scenario.flush();
    await deferAssistant(scenario, "msg-a-drain");
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "turn/end is deferred while the assistant capture is queued");
    assert.ok(scenario.logs.some(line => line.includes("commit_owed")));

    // Simulate the queue having drained elsewhere: the owed commit must still
    // be evaluated by the periodic drain, not only by replayPendingQueue.
    for (const entry of pendingJson(scenario.pendingDir)) rmSync(join(scenario.pendingDir, entry));
    assert.equal(pendingJson(scenario.pendingDir).length, 0);

    await scenario.runtime.drainTick();
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "drain tick commits the owed turn after the queue empties");
  } finally {
    scenario.cleanup();
  }
});


test("an authorization-held entry neither blocks the pending gate nor commits; it is quarantined with its reason", async () => {
  const scenario = createScenario({ pendingTokens: 1500 });
  try {
    scenario.runtime.capture(scenario.session, userEvent("msg-u-held"));
    await scenario.flush();
    const state = scenario.runtime.states.get(scenario.session.id);
    assert.ok(state, "capture creates the runtime state");

    mkdirSync(scenario.pendingDir, { recursive: true });
    const entry = {
      type: "addMessage",
      sessionId: scenario.ovSessionId,
      payload: { role: "user", parts: [{ type: "text", text: "held" }] },
      createdAt: Date.now(),
      retries: 0,
      dedupKey: "held-no-provenance",
    };
    writeFileSync(join(scenario.pendingDir, "held-no-provenance_0.json"), JSON.stringify(entry));

    const replay = await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    assert.equal(replay.held, 1, "the entry is held, never replayed");
    await scenario.runtime.refreshPendingState(state);
    assert.equal(state.hasPendingWrites, false, "a held entry is not a pending write that can still land");

    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "the held entry does not block the turn commit");

    const quarantine = readdirSync(join(scenario.pendingDir, "quarantine")).filter(name => name.endsWith(".json"));
    assert.equal(quarantine.length, 1, "the held entry is moved out of the replay queue");
    const record = JSON.parse(readFileSync(join(scenario.pendingDir, "quarantine", quarantine[0]), "utf8"));
    assert.equal(record.quarantine.reason, "missing_provenance");
  } finally {
    scenario.cleanup();
  }
});

test("commitTurnThreshold forces a commit after the configured number of turns", async () => {
  const scenario = createScenario({ tokenThreshold: 20000, pendingTokens: 100, turnThreshold: 2 });
  try {
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "the first turn commits nothing");

    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "the second turn forces the commit by turn count");
  } finally {
    scenario.cleanup();
  }
});

test("an owed commit forced by commitTurnThreshold commits once after replay", async () => {
  const scenario = createScenario({ tokenThreshold: 20000, pendingTokens: 100, turnThreshold: 1 });
  try {
    await deferAssistant(scenario, "msg-a-turn");
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "the queued assistant capture still defers the commit");
    const state = scenario.runtime.states.get(scenario.session.id);
    assert.equal(state.commitOwed?.force, true, "the owed commit records the turn-threshold force");

    scenario.setSent(true);
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "the owed forced commit runs exactly once after replay");
    assert.equal(state.commitOwed, null, "the owed marker is cleared");
  } finally {
    scenario.cleanup();
  }
});
