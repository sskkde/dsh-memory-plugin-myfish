/**
 * Docs #91 (T01): client-side idle commit debounce (`commitIdleMs`).
 *
 * 覆盖：连续捕获 / 派单两轮在空闲窗口内合并为一次 commit；提前达到
 * commitTurnThreshold 触发 commit 后清表且不再二次提交；默认 0 不启动定时器；
 * 撤回 / allow_capture=false / dispose 取消待触发定时提交；pending_tokens === 0
 * 防空提交；hasPendingWrites 到期转 commitOwed(force: true) 并在回放后补提；
 * resolveKnobs / effectiveConfig 对 commitIdleMs 与 OPENVIKING_COMMIT_IDLE_MS 的
 * 解析与范围校验。
 *
 * 全部 ISOLATED/MOCK：假客户端、临时配置与临时 pending 目录，无网络、无真实凭据。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { resolveConfig } from "../config.mjs";
import { OpenVikingRuntime } from "../runtime.mjs";
import { KNOB_BY_NAME, resolveKnobs } from "../shared/config-schema.mjs";

const OWNER_SCOPE = Object.freeze({ kind: "scoped", allow_self: true, peer_ids: Object.freeze([]) });
const CAPTURE_OFF_SCOPE = Object.freeze({
  kind: "scoped",
  allow_self: true,
  peer_ids: Object.freeze([]),
  allow_read: true,
  allow_capture: false,
});
const SESSION_ID = "sess-idle-commit";

function configEnv(root, extra = {}) {
  return {
    OPENVIKING_CREDENTIAL_SOURCE: "env",
    OPENVIKING_CLI_CONFIG_FILE: join(root, "missing-ovcli.conf"),
    OPENVIKING_CONFIG_FILE: join(root, "missing-ov.conf"),
    ...extra,
  };
}

function userEvent(id, text = "隔离用户消息") {
  return {
    type: "user/message",
    data: { id, role: "user", source: { kind: "user" }, content: [{ type: "text", text }] },
  };
}

function assistantEvent(id, text = "隔离助手最终回复") {
  return {
    type: "assistant/message",
    data: { message: { id, role: "assistant", content: [{ type: "text", text }], source: { kind: "model" } } },
  };
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function waitFor(fn, timeoutMs = 4000, intervalMs = 10) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    const value = await fn();
    if (value) return value;
    last = value;
    await sleep(intervalMs);
  }
  throw new Error(`TIMEOUT: ${String(last)}`);
}

function recordingClient() {
  const calls = [];
  const client = {
    connected: true,
    config: {},
    calls,
    pendingTokens: 0,
    failAddMessage: null,
    async healthResult() {
      calls.push("health");
      return { ok: true, status: 200 };
    },
    async ensureSessionResult(id) {
      calls.push(`ensure:${id}`);
      return { ok: true, status: 200, result: {} };
    },
    async getSession(id) {
      calls.push(`meta:${id}`);
      // OpenVikingClient.getSession already unwraps `result`.
      return { pending_tokens: client.pendingTokens };
    },
    async addMessage(id) {
      calls.push(`message:${id}`);
      if (client.failAddMessage !== null) return client.failAddMessage;
      return { ok: true, status: 200, result: {} };
    },
    async commitSession(id) {
      calls.push(`commit:${id}`);
      return { ok: true, status: 200, result: { trace_id: "trace-idle" } };
    },
    async fetchJSON(path, init) {
      calls.push(`fetch:${init?.method ?? "GET"}:${path}`);
      return { ok: true, status: 200, result: {} };
    },
  };
  return client;
}

function createScenario({
  idleMs,
  tokenThreshold = 20000,
  turnThreshold = 8,
  pendingTokens = 5000,
  scope = OWNER_SCOPE,
} = {}) {
  const root = mkdtempSync(join(tmpdir(), "myfish-idle-"));
  const previousPendingDir = process.env.OPENVIKING_PENDING_DIR;
  process.env.OPENVIKING_PENDING_DIR = join(root, "pending");

  let currentScope = scope;
  const logs = [];
  const client = recordingClient();
  client.pendingTokens = pendingTokens;
  const input = { commitTokenThreshold: tokenThreshold, commitTurnThreshold: turnThreshold };
  if (idleMs !== undefined) input.commitIdleMs = idleMs;
  const config = resolveConfig(input, configEnv(root), root);
  const runtime = new OpenVikingRuntime(
    client,
    config,
    { debug: line => logs.push(String(line)), info() {}, warn() {}, error() {} },
    () => ({ peerId: "peer-1" }),
    null,
    { resolveMemoryScope: () => currentScope },
  );
  const session = { id: SESSION_ID };
  return {
    root,
    client,
    config,
    logs,
    runtime,
    session,
    calls: client.calls,
    setScope(value) {
      currentScope = value;
    },
    flush: () => runtime.flush(session),
    cleanup() {
      for (const state of runtime.states.values()) runtime.clearIdleCommit(state);
      if (previousPendingDir === undefined) delete process.env.OPENVIKING_PENDING_DIR;
      else process.env.OPENVIKING_PENDING_DIR = previousPendingDir;
      rmSync(root, { recursive: true, force: true });
    },
  };
}

function commits(scenario) {
  return scenario.calls.filter(call => call.startsWith("commit:"));
}

function directMessages(scenario) {
  return scenario.calls.filter(call => call.startsWith("message:"));
}

function commitIndex(scenario) {
  return scenario.calls.findIndex(call => call.startsWith("commit:"));
}

function lastMessageIndex(scenario) {
  return scenario.calls.reduce(
    (latest, call, index) => (call.startsWith("message:") ? index : latest),
    -1,
  );
}

test("two rounds inside the idle window are debounced into exactly one commit", async () => {
  const scenario = createScenario({ idleMs: 80 });
  try {
    await scenario.runtime.initialize({ session: scenario.session });
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    const state = scenario.runtime.states.get(scenario.session.id);
    const timerAfterFirstCapture = state.idleCommitTimer;
    assert.ok(timerAfterFirstCapture, "capture arms the idle timer");

    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    const timerAfterFirstTurnEnd = state.idleCommitTimer;
    assert.ok(timerAfterFirstTurnEnd, "turn/end without a commit keeps the timer armed");
    assert.notEqual(timerAfterFirstTurnEnd, timerAfterFirstCapture, "turn/end resets the debounce");

    scenario.runtime.capture(scenario.session, assistantEvent("msg-a1"));
    const timerAfterSecondCapture = state.idleCommitTimer;
    assert.ok(timerAfterSecondCapture);
    assert.notEqual(timerAfterSecondCapture, timerAfterFirstTurnEnd, "a second capture resets the debounce");

    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "neither round reached a threshold");

    await waitFor(() => commits(scenario).length === 1);
    assert.equal(commits(scenario).length, 1, "the two rounds share one idle commit");
    assert.equal(directMessages(scenario).length, 2, "both rounds were written directly");
    assert.ok(
      commitIndex(scenario) > lastMessageIndex(scenario),
      "the idle commit follows both captures",
    );
    assert.equal(state.idleCommitTimer, null, "the fired timer is cleared");

    await sleep(200);
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "the idle commit never fires twice");
  } finally {
    scenario.cleanup();
  }
});

test("reaching commitTurnThreshold commits immediately, clears the timer and does not commit again", async () => {
  const scenario = createScenario({ idleMs: 80, turnThreshold: 1, pendingTokens: 5000 });
  try {
    await scenario.runtime.initialize({ session: scenario.session });
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    const state = scenario.runtime.states.get(scenario.session.id);
    assert.ok(state.idleCommitTimer, "capture arms the idle timer");

    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "the turn threshold triggers the commit at once");
    assert.equal(state.idleCommitTimer, null, "the triggered commit clears the idle timer");
    assert.equal(state.turnsSinceCommit, 0);

    await sleep(220);
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "no second idle commit is left behind");
  } finally {
    scenario.cleanup();
  }
});

test("the default commitIdleMs = 0 never arms a timer and never auto-commits", async () => {
  const scenario = createScenario({ pendingTokens: 5000 });
  try {
    await scenario.runtime.initialize({ session: scenario.session });
    assert.equal(scenario.config.commitIdleMs, 0, "the generic default keeps idle commit off");
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    const state = scenario.runtime.states.get(scenario.session.id);
    assert.equal(state.idleCommitTimer, null, "commitIdleMs = 0 does not schedule a timer");
    assert.equal(commits(scenario).length, 0, "below threshold nothing commits synchronously");

    await sleep(120);
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "no idle commit runs when the knob is off");
    assert.equal(state.idleCommitTimer, null);
  } finally {
    scenario.cleanup();
  }
});

test("a revoked scope cancels the pending idle commit", async () => {
  const scenario = createScenario({ idleMs: 60 });
  try {
    await scenario.runtime.initialize({ session: scenario.session });
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    const state = scenario.runtime.states.get(scenario.session.id);
    assert.ok(state.idleCommitTimer);

    scenario.setScope(null);
    scenario.runtime.refreshScope(state);
    assert.equal(state.disabled, true, "the missing authority fails closed");
    assert.equal(state.idleCommitTimer, null, "the refresh disarms the idle timer");

    await sleep(160);
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "no commit for the revoked scope");
  } finally {
    scenario.cleanup();
  }
});

test("allow_capture = false cancels the pending idle commit and blocks new timers", async () => {
  const scenario = createScenario({ idleMs: 60 });
  try {
    await scenario.runtime.initialize({ session: scenario.session });
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    const state = scenario.runtime.states.get(scenario.session.id);
    assert.ok(state.idleCommitTimer);

    scenario.setScope(CAPTURE_OFF_SCOPE);
    scenario.runtime.refreshScope(state);
    assert.equal(state.memoryScope?.allow_capture, false);
    assert.equal(state.idleCommitTimer, null, "the refresh disarms the idle timer");

    scenario.runtime.capture(scenario.session, assistantEvent("msg-a1"));
    await scenario.flush();
    assert.equal(state.idleCommitTimer, null, "capture-disabled sessions never arm a timer");
    assert.equal(directMessages(scenario).length, 1, "the second capture is refused");

    await sleep(160);
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "no commit when capture is not allowed");
  } finally {
    scenario.cleanup();
  }
});

test("dispose cancels the pending idle commit and only keeps its own shutdown commit", async () => {
  const scenario = createScenario({ idleMs: 60, pendingTokens: 5000 });
  try {
    await scenario.runtime.initialize({ session: scenario.session });
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    const state = scenario.runtime.states.get(scenario.session.id);
    assert.ok(state.idleCommitTimer);

    await scenario.runtime.dispose(scenario.session);
    assert.equal(state.idleCommitTimer, null, "dispose disarms the idle timer");
    assert.equal(commits(scenario).length, 1, "dispose performs exactly one shutdown commit");
    assert.ok(scenario.logs.some(line => line.includes("shutdown_commit")));

    await sleep(180);
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "the cancelled idle timer never fires after dispose");
  } finally {
    scenario.cleanup();
  }
});

test("pending_tokens === 0 never produces an empty idle commit", async () => {
  const scenario = createScenario({ idleMs: 50, pendingTokens: 0 });
  try {
    await scenario.runtime.initialize({ session: scenario.session });
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0);

    // The idle expiry calls commitTurn(state, 1), which must observe the
    // threshold-1 skip instead of committing an empty session.
    await waitFor(
      () => scenario.calls.filter(call => call.startsWith("meta:")).length >= 2,
    );
    await scenario.flush();
    assert.equal(commits(scenario).length, 0, "pending_tokens = 0 is skipped");
    assert.ok(
      scenario.logs.some(line => line.includes("commit_skipped_threshold") && line.includes('"threshold":1')),
      "the idle commit checks against the explicit 1-token floor",
    );

    await sleep(120);
    await scenario.flush();
    assert.equal(commits(scenario).length, 0);
  } finally {
    scenario.cleanup();
  }
});

test("idle expiry with queued writes records a forced owed commit and commits after replay", async () => {
  const scenario = createScenario({ idleMs: 80, pendingTokens: 5000 });
  try {
    await scenario.runtime.initialize({ session: scenario.session });
    scenario.client.failAddMessage = { ok: false, status: 503, error: { code: "UNAVAILABLE" } };
    scenario.runtime.capture(scenario.session, userEvent("msg-u1"));
    await scenario.flush();
    const state = scenario.runtime.states.get(scenario.session.id);
    assert.equal(state.hasPendingWrites, true, "the failed write latches the pending queue");

    scenario.runtime.maybeCommit(scenario.session, { type: "turn/end" });
    await scenario.flush();
    assert.equal(commits(scenario).length, 0);
    assert.ok(state.commitOwed, "turn/end records the owed commit while the write is queued");

    await waitFor(() => state.commitOwed?.force === true);
    assert.equal(commits(scenario).length, 0, "the queued write defers the idle commit");

    scenario.client.failAddMessage = null;
    await scenario.runtime.replayPendingQueue({ consumeRetries: false });
    await waitFor(() => commits(scenario).length === 1);
    await scenario.flush();
    assert.equal(commits(scenario).length, 1, "the owed commit runs once after replay");
    assert.equal(state.commitOwed, null, "the owed marker is cleared");
    assert.equal(state.hasPendingWrites, false);
    assert.equal(state.idleCommitTimer, null);
  } finally {
    scenario.cleanup();
  }
});

test("resolveKnobs declares commitIdleMs with default 0, env layer and clamped range", () => {
  const knob = KNOB_BY_NAME.get("commitIdleMs");
  assert.ok(knob, "commitIdleMs is a declared knob");
  assert.equal(knob.type, "int");
  assert.equal(knob.default, 0);
  assert.equal(knob.min, 0);
  assert.equal(knob.max, 3600000);
  assert.equal(knob.env, "OPENVIKING_COMMIT_IDLE_MS");
  assert.equal(knob.capability, "capture");

  const defaults = resolveKnobs({});
  assert.equal(defaults.settings.commitIdleMs, 0);
  assert.equal(defaults.provenance.commitIdleMs.source, "default");
  assert.equal(defaults.configured.has("commitIdleMs"), false);

  const fromEnv = resolveKnobs({ env: { OPENVIKING_COMMIT_IDLE_MS: "300000" } });
  assert.equal(fromEnv.settings.commitIdleMs, 300000);
  assert.equal(fromEnv.provenance.commitIdleMs.source, "env");
  assert.equal(fromEnv.sources.commitIdleMs, "env");
  assert.equal(fromEnv.configured.has("commitIdleMs"), true);

  const fromLayer = resolveKnobs({ layers: [{ name: "ovcli.conf", data: { commitIdleMs: 45000 } }] });
  assert.equal(fromLayer.settings.commitIdleMs, 45000);
  assert.equal(fromLayer.sources.commitIdleMs, "ovcli.conf");

  assert.equal(
    resolveKnobs({ env: { OPENVIKING_COMMIT_IDLE_MS: "99999999" } }).settings.commitIdleMs,
    3600000,
    "values above the max clamp to one hour",
  );
  assert.equal(
    resolveKnobs({ env: { OPENVIKING_COMMIT_IDLE_MS: "-1" } }).settings.commitIdleMs,
    0,
    "values below the min clamp to zero",
  );

  const invalid = resolveKnobs({ env: { OPENVIKING_COMMIT_IDLE_MS: "not-a-number" } });
  assert.equal(invalid.settings.commitIdleMs, 0);
  assert.equal(invalid.provenance.commitIdleMs.source, "default");
  assert.equal(invalid.configured.has("commitIdleMs"), false);
});

test("effectiveConfig exposes commitIdleMs with its source, override and clamp", () => {
  const root = mkdtempSync(join(tmpdir(), "myfish-idle-config-"));
  try {
    writeFileSync(join(root, "ov.conf"), JSON.stringify({
      dsh: { commitIdleMs: 120000 },
    }));

    const fileEnv = {
      OPENVIKING_CREDENTIAL_SOURCE: "env",
      OPENVIKING_CLI_CONFIG_FILE: join(root, "missing-ovcli.conf"),
      OPENVIKING_CONFIG_FILE: join(root, "ov.conf"),
    };
    const fromFile = resolveConfig({}, fileEnv, root);
    assert.equal(fromFile.commitIdleMs, 120000);
    assert.equal(fromFile.effectiveConfig.commitIdleMs.value, 120000);
    assert.equal(fromFile.effectiveConfig.commitIdleMs.source, "ov.conf");
    assert.equal(fromFile.effectiveConfig.commitIdleMs.conflict, false);

    const overridden = resolveConfig({}, {
      ...fileEnv,
      OPENVIKING_COMMIT_IDLE_MS: "300000",
    }, root);
    assert.equal(overridden.commitIdleMs, 300000);
    assert.equal(overridden.effectiveConfig.commitIdleMs.value, 300000);
    assert.equal(overridden.effectiveConfig.commitIdleMs.source, "env");
    assert.deepEqual(overridden.effectiveConfig.commitIdleMs.overridden, ["ov.conf"]);
    assert.equal(overridden.effectiveConfig.commitIdleMs.conflict, true);
    assert.ok(overridden.overrideConflicts.some(entry => entry.knob === "commitIdleMs"));

    const clamped = resolveConfig({}, {
      ...fileEnv,
      OPENVIKING_CONFIG_FILE: join(root, "missing-ov.conf"),
      OPENVIKING_COMMIT_IDLE_MS: "99999999",
    }, root);
    assert.equal(clamped.effectiveConfig.commitIdleMs.value, 3600000);
    assert.equal(clamped.effectiveConfig.commitIdleMs.source, "env");

    const defaults = resolveConfig({}, {
      ...fileEnv,
      OPENVIKING_CONFIG_FILE: join(root, "missing-ov.conf"),
    }, root);
    assert.equal(defaults.commitIdleMs, 0);
    assert.equal(defaults.effectiveConfig.commitIdleMs.value, 0);
    assert.equal(defaults.effectiveConfig.commitIdleMs.source, "default");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
