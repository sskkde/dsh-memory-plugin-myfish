/**
 * R4D-04: myfish Broker/AccessView tests (W1, 接口契约 §9.1).
 *
 * 覆盖：逐入口 view 允许/拒绝（search/read/list/skills/status/session ensure+metadata/
 * capture.write/commit/health）、未知路径 fail-closed、预算闸（调用数/字节）、view 过期、
 * deny 列表对读写的拦截、capture 策略在 provider 前生效、MCP 挂载 fail-closed。
 * 全部 ISOLATED/MOCK：内层 client 为受控 fake，无真实 OV 服务。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createMyFishBroker, createBrokerClient, operationOfCall } from "../src/myfish/access-view.mjs";

/** Records every call the inner (real) client would have made. */
function innerRecording() {
  const calls = [];
  const inner = {
    connected: true,
    config: {},
    async healthResult() { calls.push("health"); return { ok: true, status: 200 }; },
    async ensureSessionResult(sessionId) { calls.push(`ensure:${sessionId}`); return { ok: true, status: 200, result: {} }; },
    async getSession(sessionId) { calls.push(`meta:${sessionId}`); return { ok: true, result: { pending_tokens: 0 } }; },
    async addMessage(sessionId, payload) { calls.push(`message:${sessionId}`); return { ok: true, status: 200, result: {} }; },
    async commitSession(sessionId) { calls.push(`commit:${sessionId}`); return { ok: true, status: 200, result: {} }; },
    async fetchJSON(path, init) { calls.push(`fetch:${init?.method ?? "GET"}:${path}`); return { ok: true, status: 200, result: {} }; },
  };
  return { inner, calls };
}

test("operation mapping covers every fork leaf entry, unknown paths fail closed", () => {
  assert.equal(operationOfCall("fetch", "/api/v1/search/search"), "search");
  assert.equal(operationOfCall("fetch", "/api/v1/search/find", "POST"), "search");
  assert.equal(operationOfCall("fetch", "/api/v1/content/read?uri=x"), "read");
  assert.equal(operationOfCall("fetch", "/api/v1/fs/ls?uri=x"), "list");
  assert.equal(operationOfCall("fetch", "/api/v1/skills?node_limit=1"), "skills");
  assert.equal(operationOfCall("fetch", "/api/v1/system/status"), "status");
  assert.equal(operationOfCall("fetch", "/api/v1/sessions", "POST"), "session.ensure");
  assert.equal(operationOfCall("fetch", "/api/v1/sessions/s1"), "session.metadata");
  assert.equal(operationOfCall("fetch", "/api/v1/sessions/s1/messages", "POST"), "capture.write");
  assert.equal(operationOfCall("fetch", "/api/v1/sessions/s1/commit", "POST"), "commit");
  assert.equal(operationOfCall("fetch", "/api/v1/something/else"), "unknown");
  assert.equal(operationOfCall("fetch", "/api/v1/sessions/s1/messages", "GET"), "unknown");
});

test("every allowed entry passes a view; a denied entry never reaches the inner client", async () => {
  const { inner, calls } = innerRecording();
  const broker = createMyFishBroker({ policy: {} });
  const client = createBrokerClient(broker, inner);
  assert.equal((await client.healthResult()).ok, true);
  assert.equal((await client.ensureSessionResult("s1", "peer")).ok, true);
  assert.equal((await client.getSession("s1", "peer")).ok, true);
  assert.equal((await client.fetchJSON("/api/v1/system/status")).ok, true);
  assert.equal((await client.fetchJSON("/api/v1/search/search", { method: "POST", body: "{}" })).ok, true);
  assert.equal((await client.fetchJSON("/api/v1/content/read?uri=x")).ok, true);
  assert.equal((await client.fetchJSON("/api/v1/fs/ls?uri=x")).ok, true);
  assert.equal((await client.fetchJSON("/api/v1/skills?node_limit=1")).ok, true);
  assert.equal(calls.length, 8);
  assert.equal(broker.meters().search.calls, 1);
});

test("unknown ops and narrow allowlists are refused before the provider", async () => {
  const { inner, calls } = innerRecording();
  const broker = createMyFishBroker({ policy: { allowedOps: ["search"] } });
  const client = createBrokerClient(broker, inner);
  const denied = await client.fetchJSON("/api/v1/content/read?uri=x");
  assert.equal(denied.ok, false);
  assert.equal(denied.error.code, "MYFISH_VIEW_DENIED");
  const unknownPath = await client.fetchJSON("/api/v1/admin/secret");
  assert.equal(unknownPath.ok, false);
  assert.equal(unknownPath.error.code, "MYFISH_VIEW_DENIED");
  assert.equal(calls.length, 0);
  assert.equal(broker.meters().read.denied, 1);
  assert.equal(broker.meters().unknown.denied, 1);
});

test("call and byte budgets are enforced pre-flight (fail closed)", async () => {
  const { inner, calls } = innerRecording();
  const broker = createMyFishBroker({ policy: { maxCallsPerOp: { search: 2 }, maxBytesPerOp: { "capture.write": 100 } } });
  const client = createBrokerClient(broker, inner);
  for (let i = 0; i < 2; i++) {
    assert.equal((await client.fetchJSON("/api/v1/search/find", { method: "POST", body: "{}" })).ok, true);
  }
  const third = await client.fetchJSON("/api/v1/search/find", { method: "POST", body: "{}" });
  assert.equal(third.ok, false);
  assert.equal(third.error.code, "MYFISH_VIEW_DENIED");
  const big = await client.addMessage("s1", { role: "user", content: "x".repeat(200) }, "peer");
  assert.equal(big.ok, false);
  assert.equal(big.error.code, "MYFISH_VIEW_DENIED");
  assert.equal(calls.length, 2);
});

test("views expire; an expired view is refused, never used", async () => {
  let clock = 1_000;
  const broker = createMyFishBroker({ policy: {}, now: () => clock });
  const view = broker.openView({ op: "search", path: "/api/v1/search/find" });
  assert.notEqual(view, null);
  clock += 31_000;
  assert.equal(broker.useView(view), false);
  const meter = broker.meters().search;
  assert.equal(meter.calls, 0);
});

test("the deny list blocks capture.write/commit by payload body and session lifecycle by subject", async () => {
  const { inner, calls } = innerRecording();
  const denyList = {
    blocked({ op, subject, body }) {
      const haystack = `${body ?? ""}${subject ?? ""}`;
      return haystack.includes("denied-source") ? { source_id: "denied-source" } : null;
    },
  };
  const broker = createMyFishBroker({ policy: {}, denyList });
  const client = createBrokerClient(broker, inner);
  const blockedWrite = await client.addMessage("s-denied-source", { role: "user", content: "hi" }, "peer");
  assert.equal(blockedWrite.ok, false);
  // R5 delta: the direct addMessage path now checks the durable deny list FIRST (body + subject) and reports the more
  // specific restore-denied code; either way no view opens and the inner client is never called.
  assert.equal(blockedWrite.error.code, "MYFISH_RESTORE_DENIED");
  const blockedReplay = await client.fetchJSON("/api/v1/sessions/s1/messages", {
    method: "POST", body: JSON.stringify({ role: "user", content: "cite denied-source please" }),
  });
  assert.equal(blockedReplay.ok, false);
  assert.equal(blockedReplay.error.code, "MYFISH_RESTORE_DENIED");
  assert.equal(calls.length, 0);
});

test("capture policy runs before the provider: non-canonical payloads never open a view", async () => {
  const { inner, calls } = innerRecording();
  let authorizeCalls = 0;
  const broker = createMyFishBroker({
    policy: {},
    authorizeCapture: () => { authorizeCalls++; return false; },
  });
  const client = createBrokerClient(broker, inner);
  const refused = await client.addMessage("s1", { role: "user", content: "draft" }, "peer");
  assert.equal(refused.ok, false);
  assert.equal(refused.error.code, "MYFISH_CAPTURE_NOT_CANONICAL");
  assert.equal(authorizeCalls, 1);
  assert.equal(calls.length, 0);
});

test("MCP mounting is fail-closed under the broker and unchanged without one", () => {
  assert.equal(createMyFishBroker({ policy: {} }).allowsMcp(), false);
  assert.equal(createMyFishBroker({ policy: { allowMcp: true } }).allowsMcp(), true);
});

test("pending-queue replay paths map onto the same gated ops", async () => {
  const { inner, calls } = innerRecording();
  const broker = createMyFishBroker({ policy: {} });
  const client = createBrokerClient(broker, inner);
  assert.equal((await client.fetchJSON("/api/v1/sessions/s1/messages", { method: "POST", body: "{}" })).ok, true);
  assert.equal((await client.fetchJSON("/api/v1/sessions/s1/commit", { method: "POST", body: "{}" })).ok, true);
  assert.equal(broker.meters()["capture.write"].calls, 1);
  assert.equal(broker.meters().commit.calls, 1);
  assert.equal(calls.length, 2);
});
