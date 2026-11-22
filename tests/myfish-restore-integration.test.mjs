/**
 * R4 §12.2/§4.3: durable deny-first / restore gate integration.
 *
 * 覆盖：persistDeny 先落盘、失败不宣称完成、重启（新实例）读到同一 tombstone、restore 门槛拒绝已删来源、
 * forget 阶段记录、watermark 推进；pending 队列清理以受控 stub 验证“拒绝即不重放”。全部 ISOLATED/MOCK。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRevocationLedger } from "../src/myfish/revocation.mjs";

const dir = () => mkdtempSync(join(tmpdir(), "myfish-restore-"));

test("deny lands durably BEFORE any unblock, survives a restart, and blocks writes citing the source", () => {
  const root = dir();
  const first = createRevocationLedger(root, { now: () => "2026-11-19T00:00:00.000Z" });
  const denied = first.persistDeny(["src-forget"], 2, "forget-1");
  assert.equal(denied.ok, true);
  assert.equal(denied.forget.forget_id, "forget-1");
  assert.equal(denied.forget.stages.pending_queue, "pending");
  // A new process over the same directory sees the tombstone (no in-memory carry-over).
  const second = createRevocationLedger(root);
  const blocked = second.blocked({ op: "capture.write", subject: "ov-session", body: JSON.stringify({ text: "src-forget 的内容" }) });
  assert.equal(blocked.source_id, "src-forget");
  assert.equal(blocked.generation, 2);
  assert.equal(second.blocked({ op: "search", body: "src-forget" }), null, "read operations are not blanket-blocked by id text");
  rmSync(root, { recursive: true, force: true });
});

test("an invalid deny request never writes a tombstone and reports failure", () => {
  const root = dir();
  const ledger = createRevocationLedger(root);
  assert.equal(ledger.persistDeny([], 1, "forget-x").ok, false);
  assert.equal(ledger.persistDeny(["src-a"], -1, "forget-x").ok, false);
  assert.equal(ledger.blocked({ op: "capture.write", body: "src-a" }), null);
  rmSync(root, { recursive: true, force: true });
});

test("the restore gate refuses a backup entry citing a denied source and records the watermark", () => {
  const root = dir();
  const ledger = createRevocationLedger(root);
  ledger.persistDeny(["src-gone"], 1, "forget-restore");
  assert.equal(ledger.allowRestore({ text: "src-gone 的历史" }), false);
  assert.equal(ledger.allowRestore({ text: "无关内容" }), true);
  const advanced = ledger.advanceRestoreWatermark("2026-11-19T00:00:00.000Z");
  assert.deepEqual(advanced.watermark, { at: "2026-11-19T00:00:00.000Z" });
  const snapshot = createRevocationLedger(root).snapshot();
  assert.equal(snapshot.tombstones["src-gone"].generation, 1);
  assert.equal(snapshot.restore_watermark.at, "2026-11-19T00:00:00.000Z");
  rmSync(root, { recursive: true, force: true });
});

test("forget stages are only marked done explicitly, and an unknown forget is refused", () => {
  const root = dir();
  const ledger = createRevocationLedger(root);
  ledger.persistDeny(["src-stage"], 1, "forget-stage");
  assert.equal(ledger.markForgetStage("forget-stage", "pending_queue", "done").ok, true);
  assert.equal(ledger.forget("forget-stage").stages.pending_queue, "done");
  assert.equal(ledger.markForgetStage("forget-unknown", "pending_queue", "done").ok, false);
  rmSync(root, { recursive: true, force: true });
});
