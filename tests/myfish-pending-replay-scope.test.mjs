/**
 * E6 复核 P0 回归：MyFish 激活时，pending-queue 的全局重放不得绕过 Session 授权。
 *
 * 修复前：任何 scoped session 的启动/后台 drainer 都会把整个队列无条件重放；
 * 队列里的普通 payload 不携带 DSH Session 出处，于是「未登记/已失去 authority」
 * 的旧条目可以被另一条 session 的重放写进 OV（scope 未知 → 非 fail-closed）。
 *
 * 修复后（本测试锁定）：
 * - 有 broker 时 enqueue 记录 dshSessionId + 捕获时的 scope 快照；
 * - replay 前按「原始 DSH Session 的可信当前 scope」重新授权；
 * - 无出处 / 出处与 OV session 不匹配 / 当前 none / scope 已变化 → hold（不发送、不耗重试、不出队）；
 * - 允许的 commit 用当前 scope 重建 memory_policy，旧 payload 的宽 policy 不能胜出；
 * - 无 broker（upstream）时行为不变。
 *
 * 全部 ISOLATED/MOCK：临时队列目录 + 记录型 fake fetch，无真实 OV。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { deriveDshSessionId } from "../session-id.mjs";
import { enqueue, listPending, replayPending } from "../shared/pending-queue.mjs";
import { authorizePendingReplay } from "../src/myfish/replay-scope.mjs";
import { memoryPolicyFor, normalizeMemoryScope } from "../src/myfish/memory-scope.mjs";

const GROUP = Object.freeze({ kind: "scoped", allow_self: false, peer_ids: ["qq-group-20001"] });
const OWNER = Object.freeze({ kind: "scoped", allow_self: true, peer_ids: [] });

function withIsolatedPendingDir(run) {
  const dir = mkdtempSync(join(tmpdir(), "myfish-replay-scope-"));
  const name = "OPENVIKING_PENDING_DIR";
  const previous = process.env[name];
  process.env[name] = join(dir, "pending");
  return run().finally(() => {
    if (previous === undefined) delete process.env[name];
    else process.env[name] = previous;
    rmSync(dir, { recursive: true, force: true });
  });
}

/** A recording fetchJSON: replay only sends POST bodies. */
function recordingFetch() {
  const calls = [];
  const fetchJSON = async (path, init) => {
    calls.push({ path, method: init?.method ?? "GET", body: String(init?.body ?? "") });
    return { ok: true, status: 200, result: {} };
  };
  return { calls, fetchJSON };
}

/** Mirrors runtime.replayPendingQueue under the broker: authorizeEntry comes from the pure helper. */
function replayWith(scopes) {
  const { calls, fetchJSON } = recordingFetch();
  const authorizeEntry = entry => authorizePendingReplay(entry, {
    resolveMemoryScope: id => scopes[id] ?? null,
    deriveSessionId: deriveDshSessionId,
  });
  const run = options => replayPending(fetchJSON, () => {}, { consumeRetries: false, authorizeEntry, ...options });
  return { calls, run };
}

const proven = (dshSessionId, ovSessionId, memoryScope) => ({ dshSessionId, memoryScope });
const T0 = Date.now(); // fresh timestamps: stale-entry cleanup must not eat the held entries

test("legacy entry without provenance, forged provenance and revoked/none sessions are held; a matching scoped entry replays", () => withIsolatedPendingDir(async () => {
  const allowed = "dsh-session-allowed";
  const ov = deriveDshSessionId(allowed);
  const payload = text => ({ role: "user", parts: [{ type: "text", text }] });
  const { calls, run } = replayWith({ [allowed]: GROUP });

  await enqueue("addMessage", "dsh-unknown-legacy", payload("legacy"), { createdAt: T0 + 1 });
  await enqueue("addMessage", ov, payload("forged"), { createdAt: T0 + 2, dshSessionId: "dsh-session-forged" });
  await enqueue("addMessage", deriveDshSessionId("dsh-session-revoked"), payload("revoked"),
    { createdAt: T0 + 3, ...proven("dsh-session-revoked", deriveDshSessionId("dsh-session-revoked"), GROUP) });
  await enqueue("addMessage", deriveDshSessionId("dsh-session-changed"), payload("changed"),
    { createdAt: T0 + 4, ...proven("dsh-session-changed", deriveDshSessionId("dsh-session-changed"), OWNER) });
  // Partial provenance (scope snapshot but no Session id) must not be replayable either.
  await enqueue("addMessage", "dsh-partial-legacy", payload("partial"), { createdAt: T0 + 6, memoryScope: GROUP });
  await enqueue("addMessage", ov, payload("allowed"), { createdAt: T0 + 5, ...proven(allowed, ov, GROUP) });

  assert.equal((await listPending()).length, 6);
  const result = await run();
  assert.equal(result.replayed, 1);
  assert.equal(result.held, 5);
  assert.equal(calls.length, 1);
  // The two scope-recoverable holds stay queued for the bounded TTL; the
  // never-replayable entries are quarantined (kept as evidence, not resent).
  assert.equal((await listPending()).length, 2);
  assert.equal(readdirSync(join(process.env.OPENVIKING_PENDING_DIR, "quarantine")).length, 3);
}));

test("a private Session revoked after enqueue (resolver turns none) replays nothing", () => withIsolatedPendingDir(async () => {
  const dsh = "dsh-session-revoked-private";
  const ov = deriveDshSessionId(dsh);
  const scopes = { [dsh]: OWNER };
  const { calls, fetchJSON } = recordingFetch();
  const authorizeEntry = entry => authorizePendingReplay(entry, {
    resolveMemoryScope: id => scopes[id] ?? null,
    deriveSessionId: deriveDshSessionId,
  });
  await enqueue("addMessage", ov, { role: "user", parts: [{ type: "text", text: "private" }] }, { createdAt: T0 + 1, ...proven(dsh, ov, OWNER) });
  // SA owner removal turns the same Session's scope into none (durable revocation).
  scopes[dsh] = { kind: "none" };
  const result = await replayPending(fetchJSON, () => {}, { consumeRetries: false, authorizeEntry });
  assert.equal(result.replayed, 0);
  assert.equal(result.held, 1);
  assert.equal(calls.length, 0);
  assert.equal((await listPending()).length, 1);
}));

test("scope changed since capture is held even when the Session is still scoped", () => withIsolatedPendingDir(async () => {
  const dsh = "dsh-session-audience";
  const ov = deriveDshSessionId(dsh);
  const { calls, run } = replayWith({ [dsh]: GROUP });
  await enqueue("addMessage", ov, { role: "user", parts: [{ type: "text", text: "old-audience" }] }, { createdAt: T0 + 1, ...proven(dsh, ov, OWNER) });
  await enqueue("addMessage", ov, { role: "user", parts: [{ type: "text", text: "new-audience" }] }, { createdAt: T0 + 2, ...proven(dsh, ov, GROUP) });
  const result = await run();
  assert.equal(result.replayed, 1);
  assert.equal(result.held, 1);
  assert.equal(calls.length, 1);
  assert.equal((await listPending()).length, 1);
}));

test("an allowed commit replays with the CURRENT scope policy, not the stale payload policy", () => withIsolatedPendingDir(async () => {
  const dsh = "dsh-session-commit";
  const ov = deriveDshSessionId(dsh);
  const { calls, run } = replayWith({ [dsh]: GROUP });
  const stale = { keep_recent_count: 0, memory_policy: { self: { enabled: true }, peer: { enabled: true } } };
  await enqueue("commitSession", ov, stale, { createdAt: T0 + 1, ...proven(dsh, ov, GROUP) });
  const result = await run();
  assert.equal(result.replayed, 1);
  assert.equal(result.held, 0);
  const body = JSON.parse(calls[0].body);
  assert.deepEqual(body.memory_policy, memoryPolicyFor(normalizeMemoryScope(GROUP)));
  assert.equal(body.memory_policy.self?.enabled, false);
}));

test("without authorizeEntry (upstream plugin path) replay keeps its original behaviour", () => withIsolatedPendingDir(async () => {
  const { calls, fetchJSON } = recordingFetch();
  await enqueue("addMessage", "dsh-upstream-legacy", { role: "user", parts: [] }, { createdAt: T0 + 1 });
  const result = await replayPending(fetchJSON, () => {}, { consumeRetries: false });
  assert.equal(result.replayed, 1);
  assert.equal(result.held, 0);
  assert.equal(calls.length, 1);
}));

test("OpenVikingRuntime wires the gate (skipped locally when host packages are absent)", async t => {
  let OpenVikingRuntime;
  try {
    ({ OpenVikingRuntime } = await import("../runtime.mjs"));
  } catch {
    t.skip("host packages (@deepseek-ai/dsh-llm) unavailable in the local environment");
    return;
  }
  await withIsolatedPendingDir(async () => {
    const allowed = "dsh-runtime-allowed";
    const ov = deriveDshSessionId(allowed);
    const { calls, fetchJSON } = recordingFetch();
    const runtime = new OpenVikingRuntime(
      { connected: true, config: {}, fetchJSON },
      { requestTimeoutMs: 1000 },
      { debug() {}, warn() {}, error() {} },
      () => ({ peerId: "peer-1" }),
      {},
      { resolveMemoryScope: id => (id === allowed ? GROUP : null) },
    );
    await enqueue("addMessage", "dsh-runtime-legacy", { role: "user", parts: [] }, { createdAt: T0 + 1 });
    await enqueue("addMessage", ov, { role: "user", parts: [] }, { createdAt: T0 + 2, ...proven(allowed, ov, GROUP) });
    const result = await runtime.replayPendingQueue({ consumeRetries: false });
    assert.equal(result.replayed, 1);
    assert.equal(result.held, 1);
    assert.equal(calls.length, 1);
  });
});

test("OpenVikingRuntime binds the stable OV session id per replay entry, never the actor peer", async t => {
  let OpenVikingRuntime;
  try {
    ({ OpenVikingRuntime } = await import("../runtime.mjs"));
  } catch {
    t.skip("host packages (@deepseek-ai/dsh-llm) unavailable in the local environment");
    return;
  }
  await withIsolatedPendingDir(async () => {
    const allowed = "dsh-runtime-ov-session";
    const ov = deriveDshSessionId(allowed);
    const seen = [];
    const client = {
      connected: true,
      config: {},
      async fetchJSON(path, init, options) {
        seen.push({ path, options });
        return { ok: true, status: 200, result: {} };
      },
    };
    const runtime = new OpenVikingRuntime(
      client,
      { requestTimeoutMs: 1000 },
      { debug() {}, warn() {}, error() {} },
      () => ({ peerId: "peer-1" }),
      {},
      { resolveMemoryScope: id => (id === allowed ? GROUP : null) },
    );
    const payload = {
      role: "assistant",
      parts: [{ type: "text", text: "最终回复" }],
      myfish_capture: { message_id: "msg-runtime-options", dsh_session_id: allowed },
    };
    await enqueue("addMessage", ov, payload, { createdAt: T0 + 1, dshSessionId: allowed, memoryScope: GROUP });
    const result = await runtime.replayPendingQueue({ consumeRetries: false });
    assert.equal(result.replayed, 1);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].options.ovSessionId, ov);
    assert.equal(seen[0].options.dshSessionId, allowed);
    assert.equal(seen[0].options.actorPeerId, "");
  });
});

test("replay dedup identity resolves from entryOptions.ovSessionId or the messages path, never actorPeerId", async () => {
  const { createMyFishBroker, createBrokerClient } = await import("../src/myfish/access-view.mjs");
  const seen = [];
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    captureReplay: ({ payload, sessionId }) => {
      seen.push({ messageId: payload?.myfish_capture?.message_id, sessionId });
      return "allow";
    },
  });
  const inner = {
    connected: true,
    config: {},
    async fetchJSON(path, init, options) {
      seen.push({ transport: { path, options } });
      return { ok: true, status: 200, result: {} };
    },
  };
  const client = createBrokerClient(broker, inner);
  const body = messageId => JSON.stringify({
    role: "assistant",
    parts: [{ type: "text", text: "回复" }],
    myfish_capture: { message_id: messageId, dsh_session_id: "dsh-1" },
  });
  await client.fetchJSON(
    `/api/v1/sessions/${encodeURIComponent("ov-from-path")}/messages`,
    { method: "POST", body: body("msg-path") },
    { actorPeerId: "peer-actor" },
  );
  await client.fetchJSON(
    `/api/v1/sessions/${encodeURIComponent("ov-from-path")}/messages`,
    { method: "POST", body: body("msg-opt") },
    { actorPeerId: "peer-actor", dshSessionId: "dsh-1", ovSessionId: "ov-explicit" },
  );
  const replayQueries = seen.filter(item => item.messageId !== undefined);
  assert.deepEqual(replayQueries, [
    { messageId: "msg-path", sessionId: "ov-from-path" },
    { messageId: "msg-opt", sessionId: "ov-explicit" },
  ]);
  const transport = seen.filter(item => item.transport !== undefined).map(item => item.transport.options);
  assert.equal(transport.length, 2);
  assert.equal("ovSessionId" in transport[1], false, "the internal ovSessionId never reaches the transport");
  assert.equal("dshSessionId" in transport[1], false, "the internal dshSessionId never reaches the transport");
});
