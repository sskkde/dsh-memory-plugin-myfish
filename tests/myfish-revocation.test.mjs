/**
 * R4D-05: myfish revocation/restore tests (W2).
 *
 * 覆盖：deny/tombstone 先于一切清理且耐久（真实文件、原子写）；deny 失败仍封锁（不谎报已完成）；
 * broker 视图闸读到 deny 即拒（capture.write 按正文、session 生命周期按 subject）；派生清理
 * （pending queue 按 deny 过滤幂等清除）；restore 闸先读最新 tombstone/水位，被撤来源不复活；
 * forget_id 阶段账逐组件可见。全部 ISOLATED/MOCK（临时目录 + 受控 pending 队列）。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRevocationLedger } from "../src/myfish/revocation.mjs";
import { enqueue, listPending } from "../shared/pending-queue.mjs";

function tempState() {
  const dir = mkdtempSync(join(tmpdir(), "myfish-revoke-"));
  return { dir, ledger: createRevocationLedger(dir) };
}

test("deny-first durable tombstone: the file exists before anything else runs", () => {
  const { dir, ledger } = tempState();
  const result = ledger.persistDeny(["src-1", "src-2"], 7, "forget-1");
  assert.equal(result.ok, true);
  const path = join(dir, "myfish-revocation.json");
  assert.equal(existsSync(path), true);
  const raw = JSON.parse(readFileSync(path, "utf8"));
  assert.equal(raw.tombstones["src-1"].generation, 7);
  assert.equal(raw.tombstones["src-1"].forget_id, "forget-1");
  assert.equal(raw.forgets["forget-1"].stages.ledger, "done");
  assert.equal(raw.forgets["forget-1"].stages.pending_queue, "pending");
  // Monotonic generations: an older deny never overwrites a newer tombstone.
  const stale = ledger.persistDeny(["src-1"], 3, "forget-2");
  assert.equal(stale.ok, true);
  assert.equal(JSON.parse(readFileSync(path, "utf8")).tombstones["src-1"].generation, 7);
  rmSync(dir, { recursive: true, force: true });
});

test("invalid deny requests fail without writing anything (never '已完成')", () => {
  const { dir, ledger } = tempState();
  assert.equal(ledger.persistDeny([], 1).ok, false);
  assert.equal(ledger.persistDeny(["src-1"], -1).ok, false);
  assert.equal(ledger.persistDeny("src-1", 1).ok, false);
  assert.equal(existsSync(join(dir, "myfish-revocation.json")), false);
  rmSync(dir, { recursive: true, force: true });
});

test("the broker deny check blocks writes carrying denied sources, by body and subject", () => {
  const { ledger } = tempState();
  ledger.persistDeny(["src-blocked"], 5, "forget-deny");
  assert.notEqual(ledger.blocked({ op: "capture.write", subject: "s1", body: JSON.stringify({ text: "cite src-blocked" }) }), null);
  assert.notEqual(ledger.blocked({ op: "commit", subject: "s1", body: JSON.stringify({ x: "src-blocked" }) }), null);
  assert.equal(ledger.blocked({ op: "capture.write", subject: "s1", body: JSON.stringify({ text: "clean" }) }), null);
  assert.notEqual(ledger.blocked({ op: "session.ensure", subject: "session-src-blocked-9" }), null);
  assert.equal(ledger.blocked({ op: "search", subject: "s1" }), null);
});

test("derived cleanup: pending-queue entries citing denied sources are purged idempotently", async () => {
  const pendingDir = mkdtempSync(join(tmpdir(), "myfish-pending-"));
  const previous = process.env.OPENVIKING_PENDING_DIR;
  process.env.OPENVIKING_PENDING_DIR = pendingDir;
  try {
    const { ledger } = tempState();
    ledger.persistDeny(["src-gone"], 3, "forget-purge");
    await enqueue("addMessage", "s-a", { role: "user", content: "cite src-gone" });
    await enqueue("addMessage", "s-b", { role: "user", content: "clean text" });
    const purge = await ledger.purgePendingForDenied((entry) => JSON.stringify(entry ?? {}).includes("src-gone"));
    assert.equal(purge.ok, true);
    assert.equal(purge.purged.length, 1);
    const remaining = await listPending();
    assert.equal(remaining.length, 1);
    assert.equal(JSON.stringify(remaining[0].entry).includes("clean text"), true);
    // Idempotent: a second purge removes nothing more.
    const again = await ledger.purgePendingForDenied((entry) => JSON.stringify(entry ?? {}).includes("src-gone"));
    assert.equal(again.purged.length, 0);
  } finally {
    if (previous === undefined) delete process.env.OPENVIKING_PENDING_DIR;
    else process.env.OPENVIKING_PENDING_DIR = previous;
    rmSync(pendingDir, { recursive: true, force: true });
  }
});

test("restore gate reads the latest tombstones: denied payloads never replay; watermark advances", async () => {
  const { ledger } = tempState();
  const deniedEntry = { type: "addMessage", sessionId: "s-a", payload: { role: "user", content: "about src-old" } };
  const cleanEntry = { type: "addMessage", sessionId: "s-b", payload: { role: "user", content: "nothing revoked" } };
  // Before the deny, both replay.
  assert.equal(ledger.allowRestore(deniedEntry), true);
  assert.equal(ledger.allowRestore(cleanEntry), true);
  ledger.persistDeny(["src-old"], 9, "forget-restore");
  assert.equal(ledger.allowRestore(deniedEntry), false);
  assert.equal(ledger.allowRestore(cleanEntry), true);
  const advanced = ledger.advanceRestoreWatermark("2026-11-18T00:00:00.000Z");
  assert.equal(advanced.ok, true);
  assert.equal(ledger.snapshot().restore_watermark.at, "2026-11-18T00:00:00.000Z");
});

test("the durable record survives a restart (rehydration over the same state directory)", () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-reopen-"));
  const first = createRevocationLedger(dir);
  first.persistDeny(["src-persist"], 4, "forget-persist");
  const second = createRevocationLedger(dir);
  assert.notEqual(second.blocked({ op: "capture.write", subject: "s1", body: JSON.stringify({ text: "src-persist" }) }), null);
  assert.equal(second.snapshot().tombstones["src-persist"].generation, 4);
  assert.equal(second.snapshot().forgets["forget-persist"].stages.ledger, "done");
  rmSync(dir, { recursive: true, force: true });
});

test("forget stage bookkeeping stays per-component and visible", () => {
  const { ledger } = tempState();
  ledger.persistDeny(["src-x"], 2, "forget-stages");
  const marked = ledger.markForgetStage("forget-stages", "pending_queue", "done");
  assert.equal(marked.ok, true);
  assert.deepEqual(marked.stages, { ledger: "done", pending_queue: "done" });
  assert.equal(ledger.markForgetStage("forget-unknown", "pending_queue", "done").ok, false);
});
