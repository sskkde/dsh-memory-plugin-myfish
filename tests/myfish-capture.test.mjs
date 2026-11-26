/**
 * R4D-04: myfish canonical capture gate tests (W1.6).
 *
 * 覆盖：只有可信真实 inbound 与确认 sent 最终文本是规范 capture；draft/失败/unknown/worker log/
 * 摘要/合成上下文/tool 结果全部拒绝；同一 source event 只采一次（稳定 key 去重）；文件/图片
 * 归约为 delivery metadata，正文不出境。全部 ISOLATED/MOCK。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { captureKey, createCaptureDedup, isCanonicalCapture, reduceToDeliveryMetadata, withMemberId } from "../src/myfish/capture.mjs";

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

test("one source event contributes exactly one canonical capture (stable key dedup)", () => {
  const dedup = createCaptureDedup();
  const key = captureKey("ov-session", inboundEvent());
  assert.equal(dedup.seen(key), false);
  assert.equal(dedup.seen(key), true);
  assert.equal(dedup.seen(captureKey("ov-session", inboundEvent({ id: "evt-2" }))), false);
  dedup.forget(key);
  assert.equal(dedup.seen(key), false);
});

test("dedup is bounded: old keys expire FIFO without unbounded growth", () => {
  const dedup = createCaptureDedup(3);
  for (const id of ["a", "b", "c", "d"]) dedup.seen(`k-${id}`);
  assert.equal(dedup.size(), 3);
  // 'a' was evicted FIFO; re-adding it evicts the next-oldest ('b').
  assert.equal(dedup.seen("k-a"), false);
  assert.equal(dedup.seen("k-c"), true);
  assert.equal(dedup.seen("k-b"), false);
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
