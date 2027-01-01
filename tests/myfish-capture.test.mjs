/**
 * R4D-04: myfish canonical capture gate tests (W1.6).
 *
 * 覆盖：只有可信真实 inbound 与确认 sent 最终文本是规范 capture；draft/失败/unknown/worker log/
 * 摘要/合成上下文/tool 结果全部拒绝；同一 source event 只采一次（稳定 key 去重）；文件/图片
 * 归约为 delivery metadata，正文不出境。全部 ISOLATED/MOCK。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  canonicalCaptureKey,
  captureDedupPath,
  captureEventId,
  captureEventType,
  createCaptureDedup,
  isCanonicalCapture,
  reduceToDeliveryMetadata,
  withMemberId,
} from "../src/myfish/capture.mjs";

const inboundEvent = (overrides = {}) => ({
  id: "evt-1",
  type: "user/message",
  data: { role: "user", source: { kind: "user" }, content: "主人的真实输入", ...overrides.data },
  ...overrides,
});

test("trusted real inbound is canonical; the authority predicate is required", () => {
  assert.equal(isCanonicalCapture(inboundEvent(), { isTrustedInbound: () => true }), true);
  // Without the trusted-inbound binding (the isolated host holds it), the gate fails closed.
  assert.equal(isCanonicalCapture(inboundEvent(), {}), false);
  assert.equal(isCanonicalCapture(inboundEvent(), { isTrustedInbound: () => false }), false);
});

test("synthetic context, tool results and producer-owned kinds are never canonical", () => {
  assert.equal(isCanonicalCapture(inboundEvent({ data: { role: "user", source: { kind: "time-context" } } }), { isTrustedInbound: () => true }), false);
  assert.equal(isCanonicalCapture(inboundEvent({ data: { role: "user", source: { kind: "tool" } } }), { isTrustedInbound: () => true }), false);
  assert.equal(isCanonicalCapture(inboundEvent({ data: { role: "tool", source: { kind: "tool" } } }), { isTrustedInbound: () => true }), false);
  assert.equal(isCanonicalCapture(null), false);
  assert.equal(isCanonicalCapture({ id: "x" }), false);
});

test("assistant final text is canonical only with a durable sent receipt binding", () => {
  const assistant = { id: "evt-a", type: "assistant/message", data: { role: "assistant", content: "最终回复" } };
  assert.equal(isCanonicalCapture(assistant, { isConfirmedSent: () => true }), true);
  // Draft / failed / unknown: no receipt → no capture.
  assert.equal(isCanonicalCapture(assistant, {}), false);
  assert.equal(isCanonicalCapture(assistant, { isConfirmedSent: () => false }), false);
});

test("canonical capture key is session::eventType::messageId and fails closed on any missing id", () => {
  assert.equal(
    canonicalCaptureKey({ sessionId: "ov-session", eventType: "user/message", messageId: "evt-1" }),
    "ov-session::user/message::evt-1",
  );
  assert.equal(canonicalCaptureKey({ sessionId: "", eventType: "user/message", messageId: "evt-1" }), null);
  assert.equal(canonicalCaptureKey({ sessionId: "ov-session", eventType: "", messageId: "evt-1" }), null);
  assert.equal(canonicalCaptureKey({ sessionId: "ov-session", eventType: "user/message", messageId: "" }), null);
  assert.equal(canonicalCaptureKey({ sessionId: "unknown", eventType: "user/message", messageId: "evt-1" }), null);
  assert.equal(canonicalCaptureKey({ eventType: "user/message", messageId: "evt-1" }), null);
  assert.equal(canonicalCaptureKey(), null);
  assert.equal(canonicalCaptureKey(null), null);
  // The live event and the reconstructed assistant replay event use the same stable eventType.
  assert.equal(captureEventType(inboundEvent()), "user/message");
  assert.equal(captureEventType({ data: { message: { id: "m-a", role: "assistant" } } }), "assistant/message");
  assert.equal(captureEventType({ type: "custom/event" }), "custom/event");
  assert.equal(captureEventType({ type: "" }), "");
});

test("one source event contributes exactly one canonical capture (stable key dedup)", () => {
  const dedup = createCaptureDedup();
  const event = inboundEvent();
  const key = canonicalCaptureKey({ sessionId: "ov-session", eventType: captureEventType(event), messageId: captureEventId(event) });
  assert.equal(dedup.seen(key), false);
  assert.equal(dedup.seen(key), true);
  assert.equal(dedup.seen(canonicalCaptureKey({ sessionId: "ov-session", eventType: "user/message", messageId: "evt-2" })), false);
  dedup.forget(key);
  assert.equal(dedup.seen(key), false);
});

test("dedup is bounded: old keys expire FIFO without unbounded growth", () => {
  const dedup = createCaptureDedup({ limit: 3 });
  for (const id of ["a", "b", "c", "d"]) dedup.seen(`k-${id}`);
  assert.equal(dedup.size(), 3);
  // 'a' was evicted FIFO; re-adding it evicts the next-oldest ('b').
  assert.equal(dedup.seen("k-a"), false);
  assert.equal(dedup.seen("k-c"), true);
  assert.equal(dedup.seen("k-b"), false);
});

test("the default dedup bound is 4096 keys", () => {
  const dedup = createCaptureDedup();
  for (let i = 0; i < 4097; i++) dedup.seen(`key-${i}`);
  assert.equal(dedup.size(), 4096);
  assert.equal(dedup.seen("key-1"), true);
  assert.equal(dedup.seen("key-0"), false);
});

test("bounded dedup persists atomically (0o600) and reloads after a restart", () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-capture-dedup-"));
  assert.equal(
    captureDedupPath({ OPENVIKING_PENDING_DIR: join(dir, "pending") }),
    join(dir, "state", "myfish-capture-dedup.json"),
  );
  const persistPath = join(dir, "state", "myfish-capture-dedup.json");
  try {
    const first = createCaptureDedup({ limit: 3, persistPath });
    for (const id of ["a", "b", "c"]) first.seen(`k-${id}`);
    assert.equal(first.seen("k-d"), false);
    assert.equal(first.size(), 3);
    assert.equal(statSync(persistPath).mode & 0o777, 0o600);

    // A restarted process loads the persisted FIFO: the evicted key is gone, the bounded order survives.
    const restarted = createCaptureDedup({ limit: 3, persistPath });
    assert.equal(restarted.size(), 3);
    assert.equal(restarted.seen("k-b"), true);
    assert.equal(restarted.seen("k-c"), true);
    assert.equal(restarted.seen("k-d"), true);
    assert.equal(restarted.seen("k-a"), false);
    assert.equal(restarted.size(), 3);

    // forget() is durable too.
    restarted.forget("k-b");
    const again = createCaptureDedup({ limit: 3, persistPath });
    assert.equal(again.seen("k-b"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an unreadable persisted dedup file fails open for capture instead of crashing startup", () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-capture-dedup-bad-"));
  const persistPath = join(dir, "state", "myfish-capture-dedup.json");
  try {
    mkdirSync(join(dir, "state"), { recursive: true });
    writeFileSync(persistPath, "{not-json", { mode: 0o600 });
    const dedup = createCaptureDedup({ limit: 2, persistPath });
    assert.equal(dedup.size(), 0);
    assert.equal(dedup.seen("k-a"), false);
    assert.equal(createCaptureDedup({ persistPath }).size(), 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("non-text payload parts reduce to delivery metadata; bodies never travel", () => {
  const payload = {
    role: "user",
    parts: [
      { type: "text", text: "看这个文件" },
      { type: "image", url: "https://example.test/secret.png" },
      { type: "file", name: "secret.pdf", data: "AAAA" },
    ],
  };
  const reduced = reduceToDeliveryMetadata(payload);
  assert.equal(reduced.parts.length, 1);
  assert.equal(reduced.parts[0].type, "text");
  assert.equal(reduced.delivery_metadata.non_text_part_kinds.join(","), "image,file");
  assert.equal(JSON.stringify(reduced).includes("secret.png"), false);
  assert.equal(JSON.stringify(reduced).includes("AAAA"), false);
  // Text-only payloads pass through unchanged.
  const textOnly = { role: "user", parts: [{ type: "text", text: "普通文本" }] };
  assert.equal(reduceToDeliveryMetadata(textOnly).delivery_metadata, undefined);
});

test("stable member id is attached only to user capture as content attribution", () => {
  const user = { role: "user", parts: [{ type: "text", text: "hi" }] };
  assert.deepEqual(withMemberId(user, "123456789"), { ...user, member_id: "123456789" });
  assert.equal(withMemberId({ ...user, role: "assistant" }, "123456789").member_id, undefined);
  assert.equal(withMemberId(user, "../owner").member_id, undefined);
  assert.equal(withMemberId(user, "").member_id, undefined);
});
