/**
 * rev5 定向修复 (m01567) D1 回归：pending 队列头阻塞。
 *
 * rev4 真实 run 缺陷：队列头部是一条 assistant notice capture，其 Outbox intent 事后被主控标记 `dropped`；
 * SA authority 当时对 dropped 与"尚未 sent"同答 RECEIPT_NOT_SENT → OV captureReplay 判 pending →
 * retryable 拒绝 → replayPending 对 addMessage 的 retryable 结果 break，其后已 sent 的 assistant capture
 * 永远写不进。修复后：dropped 经 `sentDecisionFromAuthority` 映射为不可重试 deny，头项出队，后续 sent 项
 * 同轮写入，重复 replay 不重复写；真正仍 inflight 的头项保持原有可等待 pending 语义与顺序（不提前写后续项）。
 *
 * 说明：`index.mjs`/`runtime.mjs` 依赖宿主包（@deepseek-ai/dsh-mcp-client、dsh-llm 等），本机隔离环境不可
 * 加载（既有 runtime 测试同此环境性限制，留远端复验）；因此这里直接装配同一批真实模块（sent-decision +
 * broker/brokerClient + shared/pending-queue），队列文件为真实 pending 格式（含 myfish_capture）。
 * 全部 ISOLATED/MOCK：临时目录 + 受控 stub，无真实 OV/QQ/Jev/模型。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMyFishBroker, createBrokerClient } from "../src/myfish/access-view.mjs";
import { sentDecisionFromAuthority } from "../src/myfish/sent-decision.mjs";
import { enqueue, listPending, replayPending } from "../shared/pending-queue.mjs";

/** Mirrors index.mjs `sentDecision`: the authority's canonicalSent → "sent" | "pending" | "denied". */
const sentDecision = (authority, event, context = {}) => {
  let decision;
  try { decision = authority.canonicalSent(event, context); } catch { return "denied"; }
  return sentDecisionFromAuthority(decision);
};

/**
 * A faithful mini-mock of the SA `MyFishMemoryAuthority` AFTER the rev5 fix: full receipt-state semantics
 * (sent / pending / dropped / missing), including the non-retryable `SENT_DROPPED` code for a binding whose
 * Outbox intent was durably dropped and the replay-time `SENT_UNBOUND` refusal for never-bound drafts.
 * Mutable on purpose: the real run queued the head item while its intent was still pending, and the master
 * dropped it only afterwards — the tests reproduce exactly that order.
 */
function authorityMock() {
  const state = {
    intents: {
      "intent-head": "pending",
      "intent-tail": "pending",
    },
    bindings: {
      "msg-dropped": "intent-head",
      "msg-sent": "intent-tail",
    },
  };
  return {
    state,
    currentOwner: () => ({ ok: true, owner_id: "10001", policy_epoch: 1 }),
    capturePayload: () => null,
    canonicalSent: (event, context = {}) => {
      const id = event?.data?.message?.id ?? event?.data?.id;
      const intent = state.bindings[id];
      if (intent !== undefined) {
        const status = state.intents[intent];
        if (status === "dropped") return { ok: false, code: "SENT_DROPPED" };
        if (status !== "sent") return { ok: false, code: "RECEIPT_NOT_SENT" };
        return { ok: true, intent_id: intent };
      }
      return context.replay === true ? { ok: false, code: "SENT_UNBOUND" } : { ok: false, code: "RECEIPT_NOT_SENT" };
    },
    canonicalInbound: () => ({ ok: false, code: "INBOUND_UNBOUND" }),
    isConfirmedSent: () => false,
    isTrustedInbound: () => false,
  };
}

/** Mirrors index.mjs `captureReplay` + `createBrokerClient.fetchJSON`: the pending-queue replay path, gate included. */
function replayChain(authority, recording) {
  const broker = createMyFishBroker({ policy: {}, denyList: null });
  const inner = {
    connected: true,
    config: {},
    async fetchJSON(path, init) {
      recording.calls.push(`${init?.method ?? "GET"}:${path}`);
      recording.bodies.push(String(init?.body ?? ""));
      return { ok: true, status: 200, result: {} };
    },
  };
  const client = createBrokerClient(broker, inner);
  return (path, init) => {
    let parsed;
    try { parsed = JSON.parse(String(init?.body ?? "")); } catch { parsed = undefined; }
    if (parsed && typeof parsed === "object" && parsed.myfish_capture) {
      // index.mjs `captureReplay`: re-check the authority on the payload's provenance, then the closed mapping.
      const messageId = parsed.myfish_capture.message_id;
      const decision = sentDecision(
        authority,
        { type: "assistant/message", data: { message: { id: messageId, role: "assistant" } } },
        { sessionId: parsed.myfish_capture.dsh_session_id ?? null, replay: true },
      );
      if (decision === "pending") return Promise.resolve({ ok: false, status: 0, retryable: true, error: { code: "MYFISH_CAPTURE_PENDING" } });
      if (decision !== "sent") return Promise.resolve({ ok: false, status: 403, error: { code: "MYFISH_CAPTURE_NOT_CANONICAL" } });
      const { myfish_capture: _provenance, ...rest } = parsed;
      init = { ...init, body: JSON.stringify(rest) };
    }
    return client.fetchJSON(path, init, { actorPeerId: "peer-1" });
  };
}

const queuedCapture = (messageId, text, dshSessionId = "role-x") => ({
  role: "assistant",
  parts: [{ type: "text", text }],
  myfish_capture: { message_id: messageId, dsh_session_id: dshSessionId },
});

function withIsolatedPendingDir(run) {
  const dir = mkdtempSync(join(tmpdir(), "myfish-dropped-head-"));
  const previous = ["OPENVIKING_PENDING_DIR", "OPENVIKING_PENDING_MAX_RETRIES", "OPENVIKING_PENDING_REPLAY_LIMIT"]
    .map(name => [name, process.env[name]]);
  process.env.OPENVIKING_PENDING_DIR = join(dir, "pending");
  return run().finally(() => {
    for (const [name, value] of previous) {
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
    rmSync(dir, { recursive: true, force: true });
  });
}

test("the closed sentDecision mapping: only RECEIPT_NOT_SENT defers; SENT_DROPPED and every other code deny", () => {
  assert.equal(sentDecisionFromAuthority({ ok: true, intent_id: "i1" }), "sent");
  assert.equal(sentDecisionFromAuthority({ ok: false, code: "RECEIPT_NOT_SENT" }), "pending");
  assert.equal(sentDecisionFromAuthority({ ok: false, code: "SENT_DROPPED" }), "denied");
  assert.equal(sentDecisionFromAuthority({ ok: false, code: "SENT_UNBOUND" }), "denied");
  assert.equal(sentDecisionFromAuthority({ ok: false, code: "MESSAGE_ID_UNKNOWN" }), "denied");
  assert.equal(sentDecisionFromAuthority(null), "denied");
  assert.equal(sentDecisionFromAuthority(undefined), "denied");
  const authority = authorityMock();
  const dropped = { type: "assistant/message", data: { message: { id: "msg-dropped", role: "assistant" } } };
  authority.state.intents["intent-head"] = "dropped";
  assert.equal(sentDecision(authority, dropped, { replay: true }), "denied");
  authority.state.intents["intent-head"] = "pending";
  assert.equal(sentDecision(authority, dropped, { replay: true }), "pending");
  authority.state.intents["intent-head"] = "sent";
  assert.equal(sentDecision(authority, dropped, { replay: true }), "sent");
});

test("a dropped-head assistant capture is denied and dequeued; the later sent capture is written in the same replay; re-replay does not double-write", () => withIsolatedPendingDir(async () => {
  const authority = authorityMock();
  const recording = { calls: [], bodies: [] };
  const fetchJSON = replayChain(authority, recording);
  const pendingDir = process.env.OPENVIKING_PENDING_DIR;
  const files = () => { try { return readdirSync(pendingDir).filter(name => name.endsWith(".json")); } catch { return []; } };
  // Queue order (rev4 real-run state): head = notice whose intent is still pending at capture time, tail = the real final.
  const head = await enqueue("addMessage", "ov-sess", queuedCapture("msg-dropped", "任务已排队（notice）"), { createdAt: Date.now() });
  const tail = await enqueue("addMessage", "ov-sess", queuedCapture("msg-sent", "我能收到这条私聊。"), { createdAt: Date.now() + 1 });
  assert.equal(head.ok && tail.ok, true);
  assert.equal(files().length, 2);
  // The queued payloads are the real pending-file format, provenance-marked for the replay gate.
  const queued = files().map(name => JSON.parse(readFileSync(join(pendingDir, name), "utf8")));
  assert.ok(queued.every(entry => entry.type === "addMessage" && entry.payload.myfish_capture?.message_id));
  const messagePosts = () => recording.calls.filter(call => /^POST:\/api\/v1\/sessions\/.*\/messages$/u.test(call));

  // The master marks the head intent dropped AFTER queueing, exactly as the rev4 run did; the tail became sent.
  authority.state.intents["intent-head"] = "dropped";
  authority.state.intents["intent-tail"] = "sent";
  const first = await replayPending(fetchJSON, () => {}, { consumeRetries: false });
  // The dropped head answered deny (non-retryable) → dequeued; the sent tail was written exactly once.
  assert.equal(first.skipped, 1);
  assert.equal(first.replayed, 1);
  assert.equal(messagePosts().length, 1);
  const written = JSON.parse(recording.bodies.at(-1));
  assert.equal(written.myfish_capture, undefined);
  assert.equal(written.parts[0].text, "我能收到这条私聊。");
  assert.equal(files().length, 0);

  // A second replay over the drained queue writes nothing (at-least-once + dedup, never a double write).
  const second = await replayPending(fetchJSON, () => {}, { consumeRetries: false });
  assert.equal(second.replayed, 0);
  assert.equal(messagePosts().length, 1);
}));

test("a still-inflight head keeps the waitable pending semantics and ordered replay; once it resolves deny, the tail writes", () => withIsolatedPendingDir(async () => {
  const authority = authorityMock();
  const recording = { calls: [], bodies: [] };
  const fetchJSON = replayChain(authority, recording);
  const pendingDir = process.env.OPENVIKING_PENDING_DIR;
  const files = () => { try { return readdirSync(pendingDir).filter(name => name.endsWith(".json")); } catch { return []; } };
  await enqueue("addMessage", "ov-sess", queuedCapture("msg-dropped", "仍在发送中的 notice"), { createdAt: Date.now() });
  await enqueue("addMessage", "ov-sess", queuedCapture("msg-sent", "已确认回复"), { createdAt: Date.now() + 1 });
  assert.equal(files().length, 2);
  const messagePosts = () => recording.calls.filter(call => /^POST:\/api\/v1\/sessions\/.*\/messages$/u.test(call));
  // Head intent still pending: the retryable refusal keeps the head queued and the ordered replay must NOT
  // write the tail past it (the rev4 blocking behaviour is CORRECT for a genuinely inflight head).
  const blocked = await replayPending(fetchJSON, () => {}, { consumeRetries: false });
  assert.equal(blocked.replayed, 0);
  assert.equal(blocked.failed, 1);
  assert.equal(messagePosts().length, 0);
  assert.equal(files().length, 2);
  assert.equal((await listPending())[0].entry.payload.myfish_capture.message_id, "msg-dropped");
  // Now the head resolves as durably dropped: the same replay denies it, dequeues it and writes the tail.
  authority.state.intents["intent-head"] = "dropped";
  authority.state.intents["intent-tail"] = "sent";
  const drained = await replayPending(fetchJSON, () => {}, { consumeRetries: false });
  assert.equal(drained.replayed, 1);
  assert.equal(drained.skipped, 1);
  assert.equal(messagePosts().length, 1);
  assert.equal(JSON.parse(recording.bodies.at(-1)).parts[0].text, "已确认回复");
  assert.equal(files().length, 0);
}));
