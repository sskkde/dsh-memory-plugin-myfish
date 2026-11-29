import test from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createMyFishBroker, createBrokerClient } from '../src/myfish/access-view.mjs';
import { createRevocationLedger } from '../src/myfish/revocation.mjs';
import { OpenVikingRuntime } from '../runtime.mjs';
import { dequeue, enqueue } from '../shared/pending-queue.mjs';
import { deriveDshSessionId } from '../session-id.mjs';

function temp(t) {
  const root = mkdtempSync(join(tmpdir(), 'myfish-restore-boundary-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  return root;
}

function fakeWire(ledger) {
  const calls = [];
  const broker = createMyFishBroker({ denyList: ledger });
  const client = createBrokerClient(broker, {
    config: {},
    async healthResult() { return { ok: true }; },
    async fetchJSON(path) { calls.push(path); return { ok: true, status: 200 }; },
  });
  return { calls, broker, client };
}

for (const [name, body] of [
  ['truncated', '{'],
  ['invalid structure', JSON.stringify({ schema_version: 1, tombstones: null, forgets: {}, restore_watermark: null })],
  ['invalid tombstone', JSON.stringify({ schema_version: 1, tombstones: { 'old': { generation: -1 } }, forgets: {}, restore_watermark: null })],
]) {
  test(`restoring a ${name} authority blocks reads and replay without erasing evidence`, async t => {
    const root = temp(t);
    const path = join(root, 'myfish-revocation.json');
    writeFileSync(path, body);
    const ledger = createRevocationLedger(root);
    const { calls, client } = fakeWire(ledger);
    assert.equal((await client.healthResult()).ok, true);
    const read = await client.fetchJSON('/api/v1/search/find', { method: 'POST', body: '{}' });
    assert.equal(read.error?.code, 'MYFISH_RESTORE_DENIED');
    assert.equal(ledger.allowRestore({ payload: {} }), false);
    assert.equal(ledger.persistDeny(['old'], 1).ok, false);
    assert.equal(ledger.advanceRestoreWatermark().ok, false);
    assert.throws(() => ledger.snapshot(), /REVOCATION_LEDGER_UNAVAILABLE/);
    assert.deepEqual(calls, []);
    assert.equal(readFileSync(path, 'utf8'), body);
  });
}

test('a failed durable deny locks memory operations in that process', async t => {
  const root = temp(t);
  const ledger = createRevocationLedger(root);
  assert.equal(ledger.allowRestore({ payload: {} }), true);
  mkdirSync(join(root, 'myfish-revocation.json'));
  assert.equal(ledger.persistDeny(['old'], 1).ok, false);
  assert.equal(ledger.allowRestore({ payload: {} }), false);
  const { calls, client } = fakeWire(ledger);
  const read = await client.fetchJSON('/api/v1/search/find', { method: 'POST', body: '{}' });
  assert.equal(read.error?.code, 'MYFISH_RESTORE_DENIED');
  assert.deepEqual(calls, []);
});

test('restored pending-file provenance is checked against the current durable deny before any replay fetch', async t => {
  const root = temp(t);
  const pendingDir = join(root, 'pending');
  const saved = process.env.OPENVIKING_PENDING_DIR;
  process.env.OPENVIKING_PENDING_DIR = pendingDir;
  t.after(() => {
    if (saved === undefined) delete process.env.OPENVIKING_PENDING_DIR;
    else process.env.OPENVIKING_PENDING_DIR = saved;
  });
  const scope = { kind: 'scoped', allow_self: true, peer_ids: [] };
  const denied = 'dsh-session-revoked-fixture';
  const current = 'dsh-session-current-fixture';
  const payload = { role: 'user', parts: [{ type: 'text', text: 'synthetic non-sensitive queue probe' }] };
  const prior = await enqueue('addMessage', deriveDshSessionId(denied), payload, { dshSessionId: denied, memoryScope: scope });
  assert.equal(prior.ok, true);
  copyFileSync(join(pendingDir, prior.path), join(root, 'old-pending.json'));
  assert.equal(await dequeue(prior.path), true);
  const before = createRevocationLedger(root);
  assert.equal(before.persistDeny([denied], 2, 'synthetic-forget').ok, true);
  assert.equal(before.advanceRestoreWatermark('2026-11-29T00:00:00.000Z').ok, true);
  assert.equal(before.advanceRestoreWatermark('2026-11-28T00:00:00.000Z').code, 'RESTORE_WATERMARK_STALE');
  // Recreate the old queue slot from backup while keeping the latest separately authoritative ledger.
  copyFileSync(join(root, 'old-pending.json'), join(pendingDir, prior.path));
  assert.equal((await enqueue('addMessage', deriveDshSessionId(current), payload, { dshSessionId: current, memoryScope: scope })).ok, true);
  const restarted = createRevocationLedger(root);
  const { broker, client, calls } = fakeWire(restarted);
  const runtime = new OpenVikingRuntime(client, {}, { debug() {}, info() {}, warn() {} }, null, broker, { resolveMemoryScope: () => scope });
  const result = await runtime.replayPendingQueue();
  assert.equal(result.held, 1);
  assert.equal(result.replayed, 1);
  assert.deepEqual(calls, [`/api/v1/sessions/${deriveDshSessionId(current)}/messages`]);
  assert.equal(restarted.snapshot().tombstones[denied].generation, 2);
});
