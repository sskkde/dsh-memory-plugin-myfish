/**
 * Broker-wire integration for server-side permits (package B).
 *
 * Exercises the COMPOSED path rather than the permit helper alone: a real
 * MyFish broker + broker client + permit manager, with admissions relayed
 * through the same brokered client and the storage call reaching the inner
 * client only after the permit exists.
 *
 * Covers: strict positive read/commit, DSH vs OV session ids, default-off
 * unchanged, missing/denied permit fail-closed before the wire, absence of the
 * DSH id, per-tuple cache invalidation, and replay options not leaking the
 * internal session binding onto the transport.
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'

import { createMyFishBroker, createBrokerClient } from '../src/myfish/access-view.mjs'
import { createAuthorityPermits } from '../src/myfish/permit.mjs'
import { createStrictAuthority } from '../src/myfish/strict-authority.mjs'

const GATED_OPS = [
  'health', 'session.ensure', 'session.metadata', 'status', 'skills',
  'read', 'list', 'search', 'capture.write', 'commit', 'authority',
]

const GROUP_INPUTS = {
  subject: 'owner',
  allow_self: false,
  peer_ids: ['qq-group-20001'],
  sources: [{ source_id: 'inbound:m1', generation: 1 }],
  policy_epoch: 0,
}

function makeAuthority(getInputs = () => GROUP_INPUTS) {
  const seen = []
  return {
    seen,
    maintenanceScopeInputs(sessionId) {
      seen.push(sessionId)
      return getInputs(sessionId)
    },
  }
}

function recordingInner({ admit = () => ({ ok: true, status: 200, result: { admission: { permit_id: 'p-1' } } }) } = {}) {
  const calls = []
  const inner = {
    connected: true,
    config: {},
    calls,
    async healthResult() { calls.push({ kind: 'health' }); return { ok: true, status: 200 } },
    async ensureSessionResult(id) { calls.push({ kind: 'ensure', id }); return { ok: true, status: 200, result: {} } },
    async getSession(id) { calls.push({ kind: 'meta', id }); return { ok: true, result: {} } },
    async addMessage(id) { calls.push({ kind: 'message', id }); return { ok: true, status: 200, result: {} } },
    async commitSession(id, peer, options) { calls.push({ kind: 'commit', id, peer, options }); return { ok: true, status: 200, result: {} } },
    async fetchJSON(path, init = {}, options = {}) {
      let bodyParsed = null
      try { bodyParsed = typeof init.body === 'string' ? JSON.parse(init.body) : null } catch { bodyParsed = null }
      calls.push({ kind: 'fetch', path, method: init.method ?? 'GET', headers: { ...(init.headers ?? {}) }, body: init.body, bodyParsed, options })
      if (path === '/api/v1/myfish/authority/admit') return admit(bodyParsed)
      return { ok: true, status: 200, result: {} }
    },
  }
  return inner
}

function compose({ authority = makeAuthority(), inner = recordingInner(), verifiedSubject = () => 'owner', now = () => 1_000, permitsEnabled = true } = {}) {
  const permits = permitsEnabled
    ? createAuthorityPermits({ authority, verifiedSubject, now })
    : null
  const broker = createMyFishBroker({ policy: { allowedOps: GATED_OPS }, permits })
  const client = createBrokerClient(broker, inner)
  if (permits !== null) permits.attachBrokerClient(() => client)
  return { broker, client, inner, authority, permits }
}

const READ = '/api/v1/content/read?uri=viking://user/owner/memories/preferences/x.md'

test('strict read: admission relays through the broker, then the storage call carries the permit', async () => {
  const authority = makeAuthority()
  const inner = recordingInner()
  const { broker, client } = compose({ authority, inner })
  const response = await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-1' })
  assert.equal(response.ok, true)
  assert.deepEqual([...new Set(authority.seen)], ['dsh-real-1'], 'lookup is keyed by the actual DSH session id')
  assert.deepEqual(inner.calls.map(call => call.path), ['/api/v1/myfish/authority/admit', READ])
  assert.equal(inner.calls[0].bodyParsed.subject, 'owner')
  assert.deepEqual(inner.calls[0].bodyParsed.purposes, ['read'])
  assert.equal(inner.calls[1].headers['X-MyFish-Permit'], 'p-1')
  assert.equal('dshSessionId' in inner.calls[1].options, false, 'the DSH session id is never forwarded as wire metadata')
  const meters = broker.meters()
  assert.equal(meters.authority.calls, 1, 'the admission passed the broker authority view')
  assert.equal(meters.read.calls, 1)
})

test('strict commit: the derived OV session id never selects the authority tuple', async () => {
  const authority = makeAuthority((sessionId) => {
    assert.equal(sessionId, 'dsh-real-commit', 'maintenanceScopeInputs must receive the DSH id, not the OV id')
    return GROUP_INPUTS
  })
  const inner = recordingInner({ admit: () => ({ ok: true, status: 200, result: { admission: { permit_id: 'p-commit' } } }) })
  const { client } = compose({ authority, inner })
  const response = await client.commitSession('dsh-ov-session-1', '', {
    dshSessionId: 'dsh-real-commit',
    memoryPolicy: { self: { enabled: true }, peer: { enabled: false } },
  })
  assert.equal(response.ok, true)
  const commit = inner.calls.find(call => call.kind === 'commit')
  assert.ok(commit, 'the commit reached the inner client')
  assert.equal(commit.options.extraHeaders['X-MyFish-Permit'], 'p-commit')
  assert.equal('dshSessionId' in commit.options, false)
  assert.deepEqual(commit.options.memoryPolicy, { self: { enabled: true }, peer: { enabled: false } })
  const admission = inner.calls.find(call => call.kind === 'fetch')
  assert.deepEqual(admission.bodyParsed.purposes, ['extract', 'merge'])
})

test('strict mode fails closed before the wire when no permit can be acquired', async () => {
  const authority = makeAuthority(() => null)
  const inner = recordingInner()
  const { client } = compose({ authority, inner })
  const response = await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-1' })
  assert.equal(response.ok, false)
  assert.equal(response.error.code, 'MYFISH_PERMIT_UNAVAILABLE')
  assert.deepEqual(inner.calls, [], 'no admission and no headerless storage request')
})

test('a denied admission refuses the storage call instead of sending it without a permit', async () => {
  const inner = recordingInner({ admit: () => ({ ok: false, status: 403, error: { code: 'MYFISH_AUTHORITY_DENIED' } }) })
  const { client } = compose({ inner })
  const response = await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-1' })
  assert.equal(response.ok, false)
  assert.equal(response.error.code, 'MYFISH_PERMIT_UNAVAILABLE')
  assert.deepEqual(inner.calls.map(call => call.path), ['/api/v1/myfish/authority/admit'])
})

test('a gated call without the DSH session id is refused without any wire call', async () => {
  const inner = recordingInner()
  const { client } = compose({ inner })
  const response = await client.fetchJSON(READ, {})
  assert.equal(response.ok, false)
  assert.equal(response.error.code, 'MYFISH_PERMIT_UNAVAILABLE')
  assert.deepEqual(inner.calls, [])
})

test('a subject mismatch with the OV-verified user fails closed before the admission endpoint', async () => {
  const authority = makeAuthority(() => ({ ...GROUP_INPUTS, subject: 'qq-owner-200000001' }))
  const inner = recordingInner()
  const { client } = compose({ authority, inner })
  const response = await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-1' })
  assert.equal(response.ok, false)
  assert.equal(response.error.code, 'MYFISH_PERMIT_UNAVAILABLE')
  assert.deepEqual(inner.calls, [])
})

test('a changed source generation invalidates the cached permit at the wire level', async () => {
  let inputs = { ...GROUP_INPUTS }
  const authority = makeAuthority(() => inputs)
  let issue = 0
  const inner = recordingInner({ admit: () => ({ ok: true, status: 200, result: { admission: { permit_id: `p-${++issue}` } } }) })
  const { client } = compose({ authority, inner })
  assert.equal((await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-1' })).ok, true)
  assert.equal((await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-1' })).ok, true)
  let reads = inner.calls.filter(call => call.path === READ)
  assert.equal(reads.length, 2)
  assert.deepEqual(reads.map(call => call.headers['X-MyFish-Permit']), ['p-1', 'p-1'], 'same tuple reuses the permit')
  inputs = { ...GROUP_INPUTS, sources: [{ source_id: 'inbound:m1', generation: 2 }] }
  assert.equal((await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-1' })).ok, true)
  reads = inner.calls.filter(call => call.path === READ)
  assert.equal(reads.at(-1).headers['X-MyFish-Permit'], 'p-2', 'a new tuple must re-admit')
})

test('default-off keeps upstream behavior: no admission, no permit header, storage call proceeds', async () => {
  const authority = makeAuthority()
  const inner = recordingInner()
  const { client } = compose({ authority, inner, permitsEnabled: false })
  const read = await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-1' })
  assert.equal(read.ok, true)
  const commit = await client.commitSession('ov-1', '', { dshSessionId: 'dsh-real-1' })
  assert.equal(commit.ok, true)
  assert.deepEqual(authority.seen, [], 'the authority is never consulted with the feature off')
  assert.equal(inner.calls.some(call => call.path === '/api/v1/myfish/authority/admit'), false)
  const storageCalls = inner.calls.filter(call => call.kind === 'fetch')
  assert.equal(storageCalls.length, 1)
  assert.equal(storageCalls[0].headers['X-MyFish-Permit'], undefined)
})

test('replay options carry the queued DSH id for the permit but never leak it to the transport', async () => {
  const authority = makeAuthority()
  const inner = recordingInner({ admit: () => ({ ok: true, status: 200, result: { admission: { permit_id: 'p-replay' } } }) })
  const { client } = compose({ authority, inner })
  const response = await client.fetchJSON(
    '/api/v1/sessions/dsh-ov-session-1/commit',
    { method: 'POST', body: JSON.stringify({ keep_recent_count: 0 }) },
    { dshSessionId: 'dsh-dsh-replayed', actorPeerId: '' },
  )
  assert.equal(response.ok, true)
  assert.deepEqual([...new Set(authority.seen)], ['dsh-dsh-replayed'])
  const storage = inner.calls.find(call => call.path === '/api/v1/sessions/dsh-ov-session-1/commit')
  assert.equal(storage.headers['X-MyFish-Permit'], 'p-replay')
  assert.equal(storage.options.actorPeerId, '', 'a scoped replay must not fall back to an actor peer')
  assert.equal('dshSessionId' in storage.options, false)
})

test('an authorized pending commit replay looks the permit up by its queued DSH provenance', async (t) => {
  const { mkdtempSync, rmSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const { OpenVikingRuntime } = await import('../runtime.mjs')
  const { resolveConfig } = await import('../config.mjs')
  const { deriveDshSessionId } = await import('../session-id.mjs')
  const { enqueue, listPending } = await import('../shared/pending-queue.mjs')

  const dir = mkdtempSync(join(tmpdir(), 'myfish-permit-replay-'))
  const savedPending = process.env.OPENVIKING_PENDING_DIR
  const savedDelay = process.env.OPENVIKING_DEFERRED_REPLAY_MS
  process.env.OPENVIKING_PENDING_DIR = join(dir, 'pending')
  process.env.OPENVIKING_DEFERRED_REPLAY_MS = '600000'
  t.after(() => {
    if (savedPending === undefined) delete process.env.OPENVIKING_PENDING_DIR
    else process.env.OPENVIKING_PENDING_DIR = savedPending
    if (savedDelay === undefined) delete process.env.OPENVIKING_DEFERRED_REPLAY_MS
    else process.env.OPENVIKING_DEFERRED_REPLAY_MS = savedDelay
    rmSync(dir, { recursive: true, force: true })
  })

  const dshSessionId = 'dsh-replay-provenance-1'
  const scope = { kind: 'scoped', allow_self: true, peer_ids: [] }
  const authority = makeAuthority((sessionId) => {
    assert.equal(sessionId, dshSessionId, 'replay must use the queued DSH session id, not the OV id')
    return {
      subject: 'owner',
      allow_self: true,
      peer_ids: [],
      sources: [{ source_id: 'inbound:replay-1', generation: 1 }],
      policy_epoch: 0,
    }
  })
  const inner = recordingInner({ admit: () => ({ ok: true, status: 200, result: { admission: { permit_id: 'p-queued', expires_at: 1 } } }) })
  const { broker, client } = compose({ authority, inner })
  const runtime = new OpenVikingRuntime(
    client,
    resolveConfig({}),
    { debug: () => {}, warn: () => {}, error: () => {} },
    () => ({ peerId: 'peer-1' }),
    broker,
    { resolveMemoryScope: () => scope },
  )
  const ovSessionId = deriveDshSessionId(dshSessionId)
  const queued = await enqueue(
    'commitSession',
    ovSessionId,
    { keep_recent_count: 0, memory_policy: { self: { enabled: true }, peer: { enabled: false } } },
    { dshSessionId, memoryScope: scope },
  )
  assert.equal(queued.ok, true)

  await runtime.replayPendingQueue({ consumeRetries: false })

  assert.deepEqual([...new Set(authority.seen)], [dshSessionId])
  assert.equal((await listPending()).length, 0, 'the authorized commit replayed exactly once')
  const admission = inner.calls.find(call => call.path === '/api/v1/myfish/authority/admit')
  assert.deepEqual(admission.bodyParsed.purposes, ['extract', 'merge'])
  const commit = inner.calls.find(call => call.path === `/api/v1/sessions/${ovSessionId}/commit`)
  assert.ok(commit, 'the commit replay reached the wire')
  assert.equal(commit.headers['X-MyFish-Permit'], 'p-queued')
  assert.equal(commit.options.actorPeerId, '', 'scoped replay carries no actor peer')
  assert.equal('dshSessionId' in commit.options, false)
})

test('strict v2 status and withdrawal relay pass through the broker authority contract', async () => {
  const state = { epoch: 7, watermark: 100, instance: 'wire-inst-1', revision: 1, withdrawn: false }
  const calls = []
  const rawSource = 'inbound:qq:10001:private:event:9'
  const authority = {
    currentOwner: () => ({ ok: true, owner_id: '10001', policy_epoch: 3 }),
    maintenanceWithdrawals: () => [{
      ownerId: '10001',
      scope: { allow_self: true, peer_ids: [] },
      sources: [{ source_id: rawSource, generation: 2 }],
    }],
    maintenanceScopeInputsV2: () => ({
      subject: '10001',
      allow_self: true,
      peer_ids: [],
      sources: [{ source_id: rawSource, generation: 1 }],
      policy_epoch: 3,
    }),
    maintenanceScopeInputs: () => { throw new Error('strict v2 must not use the v1 getter') },
  }
  const inner = {
    connected: true,
    config: {},
    calls,
    async healthResult() { calls.push({ kind: 'health' }); return { ok: true, status: 200 } },
    async ensureSessionResult(id) { calls.push({ kind: 'ensure', id }); return { ok: true, status: 200, result: {} } },
    async getSession(id) { calls.push({ kind: 'meta', id }); return { ok: true, result: {} } },
    async addMessage(id) { calls.push({ kind: 'message', id }); return { ok: true, status: 200, result: {} } },
    async commitSession(id, peer, options) {
      calls.push({ kind: 'commit', id, peer, options })
      return { ok: true, status: 200, result: {} }
    },
    async fetchJSON(path, init = {}) {
      let bodyParsed = null
      try { bodyParsed = typeof init.body === 'string' ? JSON.parse(init.body) : null } catch { bodyParsed = null }
      calls.push({
        kind: 'fetch', path, headers: { ...(init.headers ?? {}) },
        body: init.body, bodyParsed,
      })
      if (path.endsWith('/api/v1/myfish/authority/status')) {
        return {
          ok: true, status: 200,
          result: {
            protocol_version: 2, healthy: true,
            policy_epoch: state.epoch, restore_watermark: state.watermark,
            authority_instance_id: state.instance, revision: state.revision,
          },
        }
      }
      if (path.endsWith('/api/v1/myfish/authority/withdraw')) {
        if (!state.withdrawn) {
          state.withdrawn = true
          state.epoch += 1
          state.watermark += 100
        }
        return {
          ok: true, status: 200,
          result: { withdrawal: { epoch: state.epoch, restore_watermark: state.watermark, applied: true } },
        }
      }
      if (path.endsWith('/api/v1/myfish/authority/admit')) {
        state.revision += 1
        return { ok: true, status: 200, result: { admission: { permit_id: 'p-broker' } } }
      }
      return { ok: true, status: 200, result: {} }
    },
  }
  const strict = createStrictAuthority({
    authority: () => authority,
    binding: { ownerId: '10001', subject: 'owner' },
    verifiedSubject: () => 'owner',
  })
  const permits = createAuthorityPermits({
    authority: () => authority,
    verifiedSubject: () => 'owner',
    strict,
    strictRequired: true,
    now: () => 1_000,
  })
  const broker = createMyFishBroker({ policy: { allowedOps: GATED_OPS }, permits })
  const client = createBrokerClient(broker, inner)
  strict.attachClient(() => client)
  permits.attachBrokerClient(() => client)
  permits.attachStrict(strict)

  const read = await client.fetchJSON(READ, {}, { dshSessionId: 'dsh-broker' })
  assert.equal(read.ok, true, 'the strict read must pass through the broker')
  const fetchCalls = calls.filter(call => call.kind === 'fetch')
  const statusCalls = fetchCalls.filter(call => call.path.endsWith('/api/v1/myfish/authority/status'))
  const withdrawCalls = fetchCalls.filter(call => call.path.endsWith('/api/v1/myfish/authority/withdraw'))
  const admitCalls = fetchCalls.filter(call => call.path.endsWith('/api/v1/myfish/authority/admit'))
  assert.ok(statusCalls.length >= 3, 'status was read through the broker on every strict check')
  assert.equal(withdrawCalls.length, 1)
  assert.equal(admitCalls.length, 1)
  for (const call of [...statusCalls, ...withdrawCalls, ...admitCalls]) {
    assert.equal('X-MyFish-Permit' in call.headers, false, `${call.path} must not carry a permit`)
  }
  assert.equal(admitCalls[0].bodyParsed.subject, 'owner')
  assert.equal('ownerId' in admitCalls[0].bodyParsed, false)
  assert.match(admitCalls[0].bodyParsed.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
  assert.match(withdrawCalls[0].bodyParsed.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
  assert.equal(JSON.stringify(withdrawCalls[0].bodyParsed).includes('inbound:'), false)
  assert.equal(JSON.stringify(withdrawCalls[0].bodyParsed).includes(rawSource), false)
  const afterRead = broker.meters().authority.calls
  assert.ok(afterRead >= 3, 'status/withdraw/admit passed the broker authority view')

  const committed = await client.commitSession('ov-session-1', '', {
    dshSessionId: 'dsh-broker',
    memoryPolicy: { self: { enabled: true }, peer: { enabled: false } },
  })
  assert.equal(committed.ok, true)
  const commit = calls.find(call => call.kind === 'commit')
  assert.ok(commit, 'the commit reached the inner client')
  assert.equal(commit.options.extraHeaders['X-MyFish-Permit'], 'p-broker')
  assert.ok(broker.meters().authority.calls > afterRead, 'the commit admission also used the broker contract')
  assert.equal(
    calls.filter(call => call.kind === 'fetch' && call.path.endsWith('/withdraw')).length,
    1,
    'the already-acked withdrawal is not replayed',
  )
})
