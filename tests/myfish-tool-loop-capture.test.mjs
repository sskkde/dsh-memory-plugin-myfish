/**
 * T03 (docs #32): 多气泡工具型 assistant 回复的 canonicalSent 权威正文捕获与延迟重放。
 *
 * 覆盖：canonicalSentPayload 纯函数；工具型 assistant（仅工具调用/无文本）实时捕获时用权威拼接正文替换并写入；
 * 无权威正文/旧版仅 { ok: true } 时绝不写空消息且旧单气泡捕获不变；延迟队列（defer）携带 myfish_capture
 * 骨架并在重放时替换为权威正文；部分气泡打断时草稿不入库；全量 dropped 出队不阻塞后续 sent；旧版字符串型
 * captureReplay 返回值（allow/pending/deny）保持兼容。全部 ISOLATED/MOCK：临时目录 + 受控 stub，无真实 OV/QQ。
 *
 * 说明：`index.mjs` 依赖宿主包（@deepseek-ai/dsh-mcp-client、dsh-llm 等），本机隔离环境不可加载（既有测试同此
 * 环境性限制，留远端 CI 复验）；因此这里装配同一批真实模块（canonicalSentPayload + access-view broker +
 * runtime + shared/pending-queue），index.mjs 的 captureReplay 闭包契约用 broker 的返回值形式直接验证。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonicalSentPayload } from "../src/myfish/capture.mjs";
import { createMyFishBroker, createBrokerClient } from "../src/myfish/access-view.mjs";
import { OpenVikingRuntime } from "../runtime.mjs";
import { resolveConfig } from "../config.mjs";
import { enqueue, replayPending } from "../shared/pending-queue.mjs";

const quietLogger = { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} };
const OWNER_SCOPE = { kind: "scoped", allow_self: true, peer_ids: [] };
const ownerHooks = () => ({ resolveMemoryScope: () => OWNER_SCOPE });

/** A tool-only assistant final: the upstream captureEvent() sees no text and returns null. */
const toolOnlyAssistantEvent = (id) => ({
  type: "assistant/message",
  data: { message: { id, role: "assistant", content: [], source: { kind: "model" } } },
});

const textAssistantEvent = (id, text) => ({
  type: "assistant/message",
  data: { message: { id, role: "assistant", content: [{ type: "text", text }], source: { kind: "model" } } },
});

/** Records the inner provider calls; the broker client is the production guard around it. */
function recordingInner() {
  const calls = [];
  const bodies = [];
  const messages = [];
  const inner = {
    connected: true,
    config: {},
    async healthResult() { calls.push("health"); return { ok: true, status: 200, result: {} }; },
    async ensureSessionResult(id) { calls.push(`ensure:${id}`); return { ok: true, status: 200, result: {} }; },
    async getSession(id) { calls.push(`meta:${id}`); return { ok: true, result: {} }; },
    async addMessage(id, payload) { calls.push(`message:${id}`); messages.push({ id, payload }); return { ok: true, status: 200, result: {} }; },
    async commitSession(id) { calls.push(`commit:${id}`); return { ok: true, status: 200, result: {} }; },
    async fetchJSON(path, init) {
      const method = init?.method ?? "GET";
      const body = String(init?.body ?? "");
      calls.push(`fetch:${method}:${path}`);
      bodies.push(body);
      // The replay path writes through fetchJSON; record it like the direct addMessage path.
      if (method === "POST" && /^\/api\/v1\/sessions\/[^/]+\/messages$/u.test(path)) {
        try { messages.push({ id: path.split("/")[4], payload: JSON.parse(body) }); } catch { /* recorded body only */ }
      }
      return { ok: true, status: 200, result: {} };
    },
  };
  return { inner, calls, bodies, messages };
}

function waitFor(check, timeoutMs = 4000, intervalMs = 10) {
  const end = Date.now() + timeoutMs;
  return (async () => {
    while (Date.now() < end) {
      const value = await check();
      if (value) return value;
      await new Promise(resolve => setTimeout(resolve, intervalMs));
    }
    throw new Error("TIMEOUT");
  })();
}

function withIsolatedPendingDir(run) {
  const dir = mkdtempSync(join(tmpdir(), "myfish-tool-loop-"));
  const previous = [
    "OPENVIKING_PENDING_DIR",
    "OPENVIKING_PENDING_MAX_RETRIES",
    "OPENVIKING_PENDING_REPLAY_LIMIT",
    "OPENVIKING_DEFERRED_REPLAY_MS",
  ].map(name => [name, process.env[name]]);
  process.env.OPENVIKING_PENDING_DIR = join(dir, "pending");
  // These tests drive replay explicitly; keep the bounded deferred timer out of the way.
  process.env.OPENVIKING_DEFERRED_REPLAY_MS = "600000";
  return run().finally(() => {
    for (const [name, value] of previous) {
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
    rmSync(dir, { recursive: true, force: true });
  });
}

const pendingFiles = () => {
  try { return readdirSync(process.env.OPENVIKING_PENDING_DIR).filter(name => name.endsWith(".json")); } catch { return []; }
};

test("canonicalSentPayload replaces assistant text, deletes top-level content and refuses empty authority text", () => {
  const payload = {
    role: "assistant",
    content: "工具调用占位",
    parts: [],
    peer_id: "peer-1",
  };
  const replaced = canonicalSentPayload(payload, { text: "第一句。第二句。" });
  assert.deepEqual(replaced, {
    role: "assistant",
    parts: [{ type: "text", text: "第一句。第二句。" }],
    peer_id: "peer-1",
  });
  assert.equal("content" in replaced, false);
  assert.equal(canonicalSentPayload(payload, { text: "" }), null);
  assert.equal(canonicalSentPayload(payload, { ok: true, intent_id: "i1" }), null);
  assert.equal(canonicalSentPayload(payload, null), null);
});

test("a tool-only assistant final is captured with the authority's canonical multi-bubble text", () => withIsolatedPendingDir(async () => {
  const { inner, messages } = recordingInner();
  const queries = [];
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    // Payload-only calls come from the brokered addMessage after the runtime's event gate.
    authorizeCapture: (query) => query.event === undefined ? true : query.event?.type === "assistant/message",
    capturePayload: (query) => {
      queries.push(query);
      return canonicalSentPayload(query.payload, { text: "第一句。第二句。" });
    },
  });
  const client = createBrokerClient(broker, inner);
  const runtime = new OpenVikingRuntime(client, resolveConfig({}), quietLogger, () => ({ peerId: "peer-1" }), broker, ownerHooks());
  runtime.capture({ id: "sess-tool" }, toolOnlyAssistantEvent("msg-tool"));
  await waitFor(() => messages.length === 1);
  assert.deepEqual(messages[0].payload, {
    role: "assistant",
    parts: [{ type: "text", text: "第一句。第二句。" }],
  });
  assert.equal(queries[0].dshSessionId, "sess-tool");
  assert.equal(queries[0].sessionId, runtime.stateFor({ id: "sess-tool" }).ovSessionId);
  await runtime.disposeAll();
}));

test("legacy single-bubble capture survives when the authority has no text field", () => withIsolatedPendingDir(async () => {
  const { inner, messages } = recordingInner();
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    authorizeCapture: (query) => query.event === undefined ? true : query.event?.type === "assistant/message",
    // Old authority shape: { ok: true, intent_id } with no text → no canonical substitution.
    capturePayload: () => null,
  });
  const client = createBrokerClient(broker, inner);
  const runtime = new OpenVikingRuntime(client, resolveConfig({}), quietLogger, () => ({ peerId: "peer-1" }), broker, ownerHooks());
  runtime.capture({ id: "sess-legacy" }, textAssistantEvent("msg-legacy", "单气泡正文"));
  await waitFor(() => messages.length === 1);
  assert.deepEqual(messages[0].payload.parts, [{ type: "text", text: "单气泡正文" }]);
  await runtime.disposeAll();
}));

test("a tool-only assistant final with no authoritative text never writes an empty message", () => withIsolatedPendingDir(async () => {
  const { inner, messages, calls } = recordingInner();
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    authorizeCapture: (query) => query.event === undefined ? true : query.event?.type === "assistant/message",
    capturePayload: () => null,
  });
  const client = createBrokerClient(broker, inner);
  const runtime = new OpenVikingRuntime(client, resolveConfig({}), quietLogger, () => ({ peerId: "peer-1" }), broker, ownerHooks());
  runtime.capture({ id: "sess-empty" }, toolOnlyAssistantEvent("msg-empty"));
  await new Promise(resolve => setTimeout(resolve, 40));
  assert.equal(messages.length, 0);
  assert.deepEqual(calls, []);
  await runtime.disposeAll();
}));

test("a deferred tool-only skeleton queues myfish_capture provenance and replays as the authoritative text", () => withIsolatedPendingDir(async () => {
  const { inner, messages, bodies } = recordingInner();
  let sent = false;
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    authorizeCapture: (query) => {
      if (query.event === undefined) return true;
      if (query.event?.type !== "assistant/message") return false;
      return sent ? true : "defer";
    },
    capturePayload: (query) => canonicalSentPayload(query.payload, { text: "第一句。第二句。" }),
    captureReplay: ({ payload }) => payload?.myfish_capture?.message_id === "msg-defer"
      ? (sent ? { decision: "allow", text: "第一句。第二句。" } : "pending")
      : "deny",
  });
  const client = createBrokerClient(broker, inner);
  const runtime = new OpenVikingRuntime(client, resolveConfig({}), quietLogger, () => ({ peerId: "peer-1" }), broker, ownerHooks());
  runtime.capture({ id: "sess-defer" }, toolOnlyAssistantEvent("msg-defer"));
  await waitFor(() => pendingFiles().length === 1);
  const [file] = pendingFiles();
  const queued = JSON.parse(readFileSync(join(process.env.OPENVIKING_PENDING_DIR, file), "utf8"));
  // Tool-only skeleton kept no body, but its provenance is the replay key.
  assert.deepEqual(queued.payload.parts, []);
  assert.equal(queued.payload.myfish_capture.message_id, "msg-defer");
  assert.equal(queued.payload.myfish_capture.dsh_session_id, "sess-defer");
  assert.equal(messages.length, 0);
  // The Outbox confirms the bubbles as `sent`: replay substitutes the authority's aggregate text.
  sent = true;
  const summary = await runtime.replayPendingQueue({ consumeRetries: false });
  assert.equal(summary.replayed, 1);
  assert.equal(messages.length, 1);
  assert.deepEqual(messages[0].payload.parts, [{ type: "text", text: "第一句。第二句。" }]);
  assert.equal(messages[0].payload.myfish_capture, undefined);
  assert.equal(JSON.parse(bodies.at(-1)).myfish_capture, undefined);
  assert.equal(pendingFiles().length, 0);
  await runtime.disposeAll();
}));

test("deferred replay replaces queued parts with only the sent bubbles' text (interrupted draft never stored)", async () => {
  const { inner, bodies, calls } = recordingInner();
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    captureReplay: ({ payload }) => payload?.myfish_capture?.message_id === "msg-multi"
      ? { decision: "allow", text: "第一句。第二句。" }
      : "deny",
  });
  const client = createBrokerClient(broker, inner);
  const body = JSON.stringify({
    role: "assistant",
    parts: [
      { type: "text", text: "第一句。" },
      { type: "text", text: "第二句草稿（被插话打断，未实发）" },
    ],
    myfish_capture: { message_id: "msg-multi", dsh_session_id: "sess-1" },
  });
  const result = await client.fetchJSON(
    "/api/v1/sessions/sess-1/messages",
    { method: "POST", body },
    { actorPeerId: "peer-1" },
  );
  assert.equal(result.ok, true);
  const written = JSON.parse(bodies.at(-1));
  assert.deepEqual(written.parts, [{ type: "text", text: "第一句。第二句。" }]);
  assert.equal(written.myfish_capture, undefined);
  assert.equal("content" in written, false);
  assert.equal(calls.at(-1), "fetch:POST:/api/v1/sessions/sess-1/messages");
});

test("legacy string captureReplay decisions remain compatible for allow/pending/deny", async () => {
  const { inner, bodies, calls } = recordingInner();
  let answer = "pending";
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    captureReplay: () => answer,
  });
  const client = createBrokerClient(broker, inner);
  const body = JSON.stringify({
    role: "assistant",
    parts: [{ type: "text", text: "旧版单气泡正文" }],
    myfish_capture: { message_id: "msg-old", dsh_session_id: "sess-1" },
  });
  const pending = await client.fetchJSON("/api/v1/sessions/sess-1/messages", { method: "POST", body }, { actorPeerId: "peer-1" });
  assert.equal(pending.ok, false);
  assert.equal(pending.error.code, "MYFISH_CAPTURE_PENDING");
  assert.equal(pending.retryable, true);
  assert.deepEqual(calls, []);
  answer = "deny";
  const denied = await client.fetchJSON("/api/v1/sessions/sess-1/messages", { method: "POST", body }, { actorPeerId: "peer-1" });
  assert.equal(denied.ok, false);
  assert.equal(denied.error.code, "MYFISH_CAPTURE_NOT_CANONICAL");
  assert.deepEqual(calls, []);
  answer = "allow";
  const allowed = await client.fetchJSON("/api/v1/sessions/sess-1/messages", { method: "POST", body }, { actorPeerId: "peer-1" });
  assert.equal(allowed.ok, true);
  const written = JSON.parse(bodies.at(-1));
  assert.deepEqual(written.parts, [{ type: "text", text: "旧版单气泡正文" }]);
  assert.equal(written.myfish_capture, undefined);
});

test("an allowed replay with no queued text and no authoritative text never writes an empty message", async () => {
  const { inner, calls } = recordingInner();
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    captureReplay: () => ({ decision: "allow", text: undefined }),
  });
  const client = createBrokerClient(broker, inner);
  const result = await client.fetchJSON(
    "/api/v1/sessions/sess-1/messages",
    { method: "POST", body: JSON.stringify({ role: "assistant", parts: [], myfish_capture: { message_id: "msg-empty", dsh_session_id: "sess-1" } }) },
    { actorPeerId: "peer-1" },
  );
  assert.equal(result.ok, false);
  assert.equal(result.error.code, "MYFISH_CAPTURE_NOT_CANONICAL");
  assert.deepEqual(calls, []);
});

test("a dropped capture is dequeued without blocking the later sent capture", () => withIsolatedPendingDir(async () => {
  const { inner, messages, bodies } = recordingInner();
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    captureReplay: ({ payload }) => {
      const messageId = payload?.myfish_capture?.message_id;
      if (messageId === "msg-dropped") return "deny";
      if (messageId === "msg-sent") return { decision: "allow", text: "第一条。第二条。" };
      return "deny";
    },
  });
  const client = createBrokerClient(broker, inner);
  const queuedCapture = (messageId) => ({
    role: "assistant",
    parts: [],
    myfish_capture: { message_id: messageId, dsh_session_id: "sess-1" },
  });
  const createdAt = Date.now();
  await enqueue("addMessage", "ov-sess", queuedCapture("msg-dropped"), { createdAt });
  await enqueue("addMessage", "ov-sess", queuedCapture("msg-sent"), { createdAt: createdAt + 1 });
  assert.equal(pendingFiles().length, 2);
  const send = (path, init) => client.fetchJSON(path, init, { actorPeerId: "peer-1" });
  const first = await replayPending(send, () => {}, { consumeRetries: false });
  // The dropped head answered a non-retryable deny → dequeued; the sent tail was written in the same pass.
  assert.equal(first.skipped, 1);
  assert.equal(first.replayed, 1);
  assert.equal(messages.length, 1);
  assert.deepEqual(messages[0].payload.parts, [{ type: "text", text: "第一条。第二条。" }]);
  assert.equal(pendingFiles().length, 0);
  const second = await replayPending(send, () => {}, { consumeRetries: false });
  assert.equal(second.replayed, 0);
  assert.equal(messages.length, 1);
  assert.equal(JSON.parse(bodies.at(-1)).myfish_capture, undefined);
}));
