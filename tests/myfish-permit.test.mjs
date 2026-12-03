/**
 * Server-side permit acquisition for the memory plugin (package B).
 *
 * Covers: authority tuple relay (subject/scope/sources/epoch), admission
 * caching per exact tuple+family, denied admissions yield no permit, TTL reuse,
 * subject binding to the OV-verified wire identity, stale sources/generation/
 * epoch invalidation, in-flight dropAll/disable, malformed tuple refusal, and
 * family mapping for gated ops.
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'

import { createAuthorityPermits, permitFamilyFor } from '../src/myfish/permit.mjs'
import { createStrictAuthority, normalizeSubjectBinding } from '../src/myfish/strict-authority.mjs'

function makeAuthority(inputs) {
  const seen = []
  return {
    seen,
    maintenanceScopeInputs(sessionId) {
      seen.push(sessionId)
      return typeof inputs === 'function' ? inputs(sessionId) : inputs
    },
  }
}

function makeWire(handler) {
  const calls = []
  return {
    calls,
    fetchJSON: async (path, init = {}, options = {}) => {
      calls.push({ path, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null, options })
      return handler(path, init, options)
    },
  }
}

const GROUP_INPUTS = {
  subject: 'owner',
  allow_self: false,
  peer_ids: ['qq-group-20001'],
  sources: [{ source_id: 'inbound:m1', generation: 1 }],
  policy_epoch: 0,
}

const verifiedOwner = () => 'owner'

function permitManager({ authority = makeAuthority(GROUP_INPUTS), wire = null, ...rest } = {}) {
  const permits = createAuthorityPermits({
    authority,
    verifiedSubject: verifiedOwner,
    now: () => 1_000,
    ...rest,
  })
  if (wire !== null) permits.attachBrokerClient(() => wire)
  return permits
}

const okAdmission = (id) => () => ({ ok: true, status: 200, result: { admission: { permit_id: id } } })

async function until(predicate) {
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    if (predicate()) return
    await new Promise(resolve => setImmediate(resolve))
  }
  throw new Error('test condition was not reached')
}

test('permitFor relays the authority tuple by the DSH session id and caches per tuple+family', async () => {
  const authority = makeAuthority(GROUP_INPUTS)
  const wire = makeWire(okAdmission('p-1'))
  const permits = permitManager({ authority, wire })
  const first = await permits.permitFor('dsh-session-real', 'read')
  assert.equal(first, 'p-1')
  const second = await permits.permitFor('dsh-session-real', 'read')
  assert.equal(second, 'p-1')
  assert.equal(wire.calls.length, 1, 'cached permit must not re-admit')
  // Fresh admission checks the live tuple twice; even the cache hit reads it once.
  assert.deepEqual(authority.seen, Array(3).fill('dsh-session-real'))
  const body = wire.calls[0].body
  assert.deepEqual(body, {
    subject: 'owner',
    purposes: ['read'],
    allow_self: false,
    peer_ids: ['qq-group-20001'],
    sources: [{ source_id: 'inbound:m1', generation: 1 }],
    policy_epoch: 0,
  })
})

test('denied admission yields no permit (fail-closed)', async () => {
  const wire = makeWire(() => ({ ok: false, status: 403, error: { code: 'MYFISH_AUTHORITY_DENIED' } }))
  const permits = permitManager({ wire })
  const permit = await permits.permitFor('session-1', 'read')
  assert.equal(permit, null)
  assert.equal(permits.stats().cached, 0)
})

test('expired cache re-admits and a changed peer/source/epoch tuple re-admits', async () => {
  let clock = 1_000
  const wire = makeWire(() => ({ ok: true, status: 200, result: { admission: { permit_id: `p-${clock}` } } }))
  let inputs = { ...GROUP_INPUTS }
  const permits = createAuthorityPermits({
    authority: makeAuthority(() => inputs),
    verifiedSubject: verifiedOwner,
    now: () => clock,
    ttlMs: 10_000,
  })
  permits.attachBrokerClient(() => wire)
  assert.equal(await permits.permitFor('s', 'read'), 'p-1000')
  clock = 7_000
  assert.equal(await permits.permitFor('s', 'read'), 'p-7000', 'expired cache re-admits')
  clock = 7_100
  inputs = { ...GROUP_INPUTS, peer_ids: ['qq-group-30001'] }
  assert.equal(await permits.permitFor('s', 'read'), 'p-7100', 'scope change re-admits')
  inputs = { ...GROUP_INPUTS, sources: [{ source_id: 'inbound:m1', generation: 2 }] }
  assert.equal(await permits.permitFor('s', 'read'), 'p-7100', 'source generation change re-admits')
  inputs = { ...GROUP_INPUTS, policy_epoch: 3 }
  assert.equal(await permits.permitFor('s', 'read'), 'p-7100', 'epoch change re-admits')
  assert.equal(wire.calls.length, 5)
  // The exact same tuple again hits the cache, never the wire.
  assert.equal(await permits.permitFor('s', 'read'), 'p-7100')
  assert.equal(wire.calls.length, 5)
})

test('an unprovable transport identity refuses locally (fail-closed, no admission call)', async () => {
  const wire = makeWire(okAdmission('p-x'))
  const permits = createAuthorityPermits({ authority: makeAuthority(GROUP_INPUTS), verifiedSubject: () => null, now: () => 1_000 })
  permits.attachBrokerClient(() => wire)
  assert.equal(await permits.permitFor('s', 'read'), null)
  assert.equal(wire.calls.length, 0, 'no admission may be attempted without a provable subject')
  assert.equal(permits.stats().cached, 0)
})

test('a subject mismatch between the SA authority and the OV-verified user refuses, never rewrites identity', async () => {
  const logs = []
  const wire = makeWire(okAdmission('p-x'))
  const permits = createAuthorityPermits({
    authority: makeAuthority({ ...GROUP_INPUTS, subject: 'qq-owner-200000001' }),
    verifiedSubject: verifiedOwner,
    now: () => 1_000,
    log: (stage) => logs.push(stage),
  })
  permits.attachBrokerClient(() => wire)
  assert.equal(await permits.permitFor('s', 'read'), null)
  assert.equal(wire.calls.length, 0)
  assert.ok(logs.includes('permit.subject_mismatch'))
  assert.equal(permits.stats().cached, 0)
})

test('a tuple that changes while the admission is awaited is never cached or returned', async () => {
  let release
  const gate = new Promise(resolve => { release = resolve })
  const wire = makeWire(async () => {
    await gate
    return { ok: true, status: 200, result: { admission: { permit_id: 'p-stale' } } }
  })
  let reads = 0
  const authority = {
    maintenanceScopeInputs() {
      reads += 1
      return reads === 1 ? GROUP_INPUTS : { ...GROUP_INPUTS, policy_epoch: 9 }
    },
  }
  const logs = []
  const permits = createAuthorityPermits({ authority, verifiedSubject: verifiedOwner, now: () => 1_000, log: (stage) => logs.push(stage) })
  permits.attachBrokerClient(() => wire)
  const pending = permits.permitFor('s', 'read')
  while (wire.calls.length === 0) await new Promise(resolve => setImmediate(resolve))
  release()
  assert.equal(await pending, null)
  assert.equal(permits.stats().cached, 0)
  assert.ok(logs.includes('permit.tuple_changed'))
})

test('dropAll invalidates an in-flight admission and the next lookup re-admits', async () => {
  let release
  const gate = new Promise(resolve => { release = resolve })
  let admissions = 0
  const wire = makeWire(async () => {
    admissions += 1
    if (admissions === 1) await gate
    return { ok: true, status: 200, result: { admission: { permit_id: `p-${admissions}` } } }
  })
  const permits = permitManager({ wire })
  const pending = permits.permitFor('s', 'read')
  while (wire.calls.length === 0) await new Promise(resolve => setImmediate(resolve))
  permits.dropAll()
  release()
  assert.equal(await pending, null, 'the stale admission response must not repopulate the cache')
  assert.equal(permits.stats().cached, 0)
  assert.equal(await permits.permitFor('s', 'read'), 'p-2')
  assert.equal(permits.stats().cached, 1)
})

test('disable invalidates an in-flight admission and every later lookup', async () => {
  let release
  const gate = new Promise(resolve => { release = resolve })
  let admissions = 0
  const wire = makeWire(async () => {
    admissions += 1
    await gate
    return { ok: true, status: 200, result: { admission: { permit_id: `p-${admissions}` } } }
  })
  const permits = permitManager({ wire })
  const pending = permits.permitFor('s', 'read')
  while (wire.calls.length === 0) await new Promise(resolve => setImmediate(resolve))
  permits.disable()
  release()
  assert.equal(await pending, null)
  assert.equal(await permits.permitFor('s', 'read'), null)
  assert.equal(wire.calls.length, 1, 'a disabled manager never admits again')
  assert.deepEqual(permits.stats(), { cached: 0, disabled: true })
})

test('an authority without maintenanceScopeInputs disables acquisition', async () => {
  const wire = makeWire(okAdmission('x'))
  const permits = permitManager({ authority: makeAuthority(null), wire })
  assert.equal(await permits.permitFor('s', 'read'), null)
  assert.equal(wire.calls.length, 0)
})

test('malformed or widened authority answers refuse instead of defaulting to an empty tuple', async () => {
  const wire = makeWire(okAdmission('p'))
  const cases = [
    ['empty source list', { ...GROUP_INPUTS, sources: [] }],
    ['omitted source list', { ...GROUP_INPUTS, sources: undefined }],
    ['empty source id', { ...GROUP_INPUTS, sources: [{ source_id: '', generation: 1 }] }],
    ['zero generation', { ...GROUP_INPUTS, sources: [{ source_id: 'inbound:x', generation: 0 }] }],
    ['conflicting duplicate generations', { ...GROUP_INPUTS, sources: [{ source_id: 'inbound:x', generation: 2 }, { source_id: 'inbound:x', generation: 1 }] }],
    ['omitted policy epoch', { ...GROUP_INPUTS, policy_epoch: undefined }],
    ['negative policy epoch', { ...GROUP_INPUTS, policy_epoch: -1 }],
    ['string policy epoch', { ...GROUP_INPUTS, policy_epoch: '0' }],
    ['nonboolean allow_self', { ...GROUP_INPUTS, allow_self: 'true' }],
    ['empty audience (self off, no peers)', { ...GROUP_INPUTS, allow_self: false, peer_ids: [] }],
    ['omitted peer list', { ...GROUP_INPUTS, peer_ids: undefined }],
    ['malformed peer id', { ...GROUP_INPUTS, peer_ids: [42] }],
  ]
  for (const [label, broken] of cases) {
    const permits = permitManager({ authority: makeAuthority(broken), wire })
    assert.equal(await permits.permitFor('s', 'read'), null, label)
  }
  assert.equal(wire.calls.length, 0)
})

test('permitFamilyFor maps gated ops only', () => {
  assert.equal(permitFamilyFor('read', 'GET', '/api/v1/content/read?uri=x'), 'read')
  assert.equal(permitFamilyFor('list', 'GET', '/api/v1/fs/ls?uri=x'), 'read')
  assert.equal(permitFamilyFor('search', 'POST', '/api/v1/search/search'), 'read')
  assert.equal(permitFamilyFor('commit', 'POST', '/api/v1/sessions/s/commit'), 'commit')
  assert.equal(permitFamilyFor('authority', 'POST', '/api/v1/myfish/authority/admit'), null)
  assert.equal(permitFamilyFor('health', 'GET', '/health'), null)
  assert.equal(permitFamilyFor('capture.write', 'POST', '/api/v1/sessions/s/messages'), null)
  assert.equal(permitFamilyFor('unknown', 'GET', '/api/v1/whatever'), null)
})

test('disable during the initial tuple await invalidates even a cached permit', async () => {
  let gate = null
  let release = null
  let calls = 0
  const authority = {
    maintenanceScopeInputs: async () => {
      calls += 1
      if (calls === 3) await gate
      return GROUP_INPUTS
    },
  }
  const wire = makeWire(okAdmission('p-initial'))
  const permits = permitManager({ authority, wire })
  assert.equal(await permits.permitFor('s', 'read'), 'p-initial')
  assert.equal(permits.stats().cached, 1)
  gate = new Promise(resolve => { release = resolve })
  const pending = permits.permitFor('s', 'read')
  await until(() => calls === 3)
  permits.disable()
  release()
  assert.equal(await pending, null, 'the cached permit must not survive the invalidation')
  assert.deepEqual(permits.stats(), { cached: 0, disabled: true })
  assert.equal(wire.calls.length, 1, 'no admission ran after the invalidation')
})

test('dropAll during the post-admission tuple await discards the freshly issued permit', async () => {
  let gate = null
  let release = null
  let calls = 0
  const authority = {
    maintenanceScopeInputs: async () => {
      calls += 1
      if (calls === 2) await gate
      return GROUP_INPUTS
    },
  }
  const wire = makeWire(okAdmission('p-post'))
  gate = new Promise(resolve => { release = resolve })
  const permits = permitManager({ authority, wire })
  const pending = permits.permitFor('s', 'read')
  await until(() => calls === 2 && wire.calls.length === 1)
  permits.dropAll()
  release()
  assert.equal(await pending, null, 'an admission racing a drop must not cache its permit')
  assert.equal(permits.stats().cached, 0)
  assert.equal(wire.calls.length, 1)
})

test('a verified-subject change during the initial tuple await refuses before admission', async () => {
  let gate = null
  let release = null
  let subjectReads = 0
  const authority = {
    maintenanceScopeInputs: async () => {
      await gate
      return GROUP_INPUTS
    },
  }
  const wire = makeWire(okAdmission('p-subject'))
  gate = new Promise(resolve => { release = resolve })
  const permits = createAuthorityPermits({
    authority,
    verifiedSubject: () => ((subjectReads += 1) === 1 ? 'owner' : 'other'),
    now: () => 1_000,
  })
  permits.attachBrokerClient(() => wire)
  const pending = permits.permitFor('s', 'read')
  await until(() => subjectReads === 1)
  release()
  assert.equal(await pending, null)
  assert.equal(wire.calls.length, 0, 'the admission must not run under a changed identity')
  assert.equal(permits.stats().cached, 0)
})

test('a permit request that throws returns null and logs no provider detail', async () => {
  const logs = []
  const wire = {
    calls: 0,
    async fetchJSON() {
      this.calls += 1
      throw new Error('secret provider detail')
    },
  }
  const permits = createAuthorityPermits({
    authority: makeAuthority(GROUP_INPUTS),
    verifiedSubject: verifiedOwner,
    now: () => 1_000,
    log: (stage, data) => logs.push({ stage, data }),
  })
  permits.attachBrokerClient(() => wire)
  assert.equal(await permits.permitFor('s', 'read'), null)
  assert.equal(permits.stats().cached, 0)
  assert.ok(logs.some(entry => entry.stage === 'permit.admission_error'))
  assert.equal(JSON.stringify(logs).includes('secret provider detail'), false)
})

test('commit family requests extract+merge purposes', async () => {
  const wire = makeWire(okAdmission('p-c'))
  const permits = permitManager({ wire })
  assert.equal(await permits.permitFor('s', 'commit'), 'p-c')
  assert.deepEqual(wire.calls[0].body.purposes, ['extract', 'merge'])
})

// ---------------------------------------------------------------------------
// Strict v2: explicit subject binding, protocol v2 status, withdrawal replay.
// ---------------------------------------------------------------------------

const STRICT_BINDING = { ownerId: '10001', subject: 'owner' }
const STRICT_WITHDRAWAL = {
  ownerId: '10001',
  scope: { allow_self: false, peer_ids: ['qq-group-1'] },
  sources: [{ source_id: 'inbound:1', generation: 2 }],
}
const STRICT_FOREIGN_WITHDRAWAL = {
  ownerId: '10002',
  scope: { allow_self: false, peer_ids: ['qq-group-2'] },
  sources: [{ source_id: 'inbound:foreign:1', generation: 2 }],
}

function strictHarness({
  ownerOk = true,
  ownerId = '10001',
  withdrawals = [],
  status = {},
  withdrawHandler = null,
  verifiedSubject = 'owner',
  scope = { allow_self: false, peer_ids: ['qq-group-1'] },
  scopeSources = [{ source_id: 'inbound:1', generation: 1 }],
} = {}) {
  const state = {
    ownerOk,
    ownerId,
    withdrawals: withdrawals.map(record => structuredClone(record)),
    withdrawalsUnknown: false,
    status: {
      protocol_version: 2, healthy: true, policy_epoch: 7, restore_watermark: 100,
      authority_instance_id: 'inst-1', revision: 1, ...status,
    },
    withdrawHandler,
    verifiedSubject,
  }
  if (status === null) state.status = null
  const calls = []
  const wire = {
    calls,
    async fetchJSON(path, init = {}) {
      const body = typeof init.body === 'string' ? JSON.parse(init.body) : null
      calls.push({ path, method: init.method ?? 'GET', body })
      if (path === '/api/v1/myfish/authority/status') {
        if (state.status === null) return { ok: false, status: 503 }
        return { ok: true, status: 200, result: { ...state.status } }
      }
      if (path === '/api/v1/myfish/authority/withdraw') {
        if (typeof state.withdrawHandler === 'function') return state.withdrawHandler(body)
        // The real server bumps the epoch and advances the watermark on an
        // applied withdrawal; a replay would return applied:false unchanged.
        state.status.policy_epoch += 1
        state.status.restore_watermark += 100
        state.status.revision = (state.status.revision ?? 0) + 1
        return {
          ok: true, status: 200,
          result: {
            withdrawal: {
              epoch: state.status.policy_epoch,
              restore_watermark: state.status.restore_watermark,
              applied: true,
            },
          },
        }
      }
      if (path === '/api/v1/myfish/authority/admit') {
        // A successful admission itself advances the volatile revision.
        state.status.revision = (state.status.revision ?? 0) + 1
        return { ok: true, status: 200, result: { admission: { permit_id: 'p-v2' } } }
      }
      return { ok: true, status: 200, result: {} }
    },
  }
  const authority = {
    state,
    v1Calls: 0,
    v2Calls: 0,
    currentOwner() { return state.ownerOk ? { ok: true, owner_id: state.ownerId, policy_epoch: 3 } : { ok: false, code: 'OWNER_UNBOUND' } },
    maintenanceWithdrawals() { return state.withdrawalsUnknown ? null : state.withdrawals },
    maintenanceScopeInputs() {
      this.v1Calls += 1
      throw new Error('strict v2 must not call maintenanceScopeInputs')
    },
    maintenanceScopeInputsV2() {
      this.v2Calls += 1
      return {
        subject: state.ownerId,
        allow_self: scope.allow_self,
        peer_ids: [...scope.peer_ids],
        sources: scopeSources.map(entry => ({ ...entry })),
        policy_epoch: 3,
      }
    },
  }
  const strict = createStrictAuthority({
    authority,
    binding: STRICT_BINDING,
    verifiedSubject: () => state.verifiedSubject,
  })
  strict.attachClient(() => wire)
  const permits = createAuthorityPermits({
    authority,
    verifiedSubject: () => state.verifiedSubject,
    strict,
    strictRequired: true,
    now: () => 1_000,
  })
  permits.attachBrokerClient(() => wire)
  permits.attachStrict(strict)
  return { state, calls, wire, authority, strict, permits }
}

test('the explicit subject binding is the only mapping source and rejects QQ-numeric subjects', () => {
  assert.deepEqual(normalizeSubjectBinding({ ownerId: '10001', subject: 'owner' }), { ownerId: '10001', subject: 'owner' })
  assert.equal(normalizeSubjectBinding({ ownerId: '10001', subject: 'owner', extra: true })?.subject, 'owner')
  assert.equal(normalizeSubjectBinding({ ownerId: '10001', subject: '200000001' }), null)
  assert.equal(normalizeSubjectBinding({ ownerId: '', subject: 'owner' }), null)
  assert.equal(normalizeSubjectBinding({ ownerId: '10001' }), null)
  assert.equal(normalizeSubjectBinding(null), null)
})

test('strict v2 refuses when the OV verified subject is not the bound subject (no status call)', async () => {
  const harness = strictHarness({ verifiedSubject: 'someone-else' })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.length, 0)
})

test('strict v2 refuses a legacy server without protocol_version:2 (no withdrawal/admit)', async () => {
  const harness = strictHarness()
  harness.state.status = { healthy: true, policy_epoch: 7 }
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.deepEqual(harness.calls.map(call => call.path), ['/api/v1/myfish/authority/status'])
})

test('strict v2 refuses unhealthy status and a non-integer epoch', async () => {
  const unhealthy = strictHarness({ status: { healthy: false } })
  assert.equal(await unhealthy.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(unhealthy.calls.some(call => call.path.endsWith('/admit')), false)
  const badEpoch = strictHarness({ status: { policy_epoch: '7' } })
  assert.equal(await badEpoch.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(badEpoch.calls.some(call => call.path.endsWith('/admit')), false)
})

test('strict v2 refuses unknown/null withdrawals and a missing SA method', async () => {
  const unknown = strictHarness({ withdrawals: [] })
  unknown.state.withdrawalsUnknown = true
  assert.equal(await unknown.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(unknown.calls.some(call => call.path.endsWith('/admit')), false)

  const missing = strictHarness({ withdrawals: [] })
  delete missing.authority.maintenanceWithdrawals
  assert.equal(await missing.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(missing.calls.some(call => call.path.endsWith('/admit')), false)
})

test('strict v2 refuses unattributable or omitted-scope withdrawal records instead of widening them', async () => {
  const missingOwner = strictHarness({
    withdrawals: [{ scope: null, sources: [{ source_id: 'inbound:1', generation: 2 }] }],
  })
  assert.equal(await missingOwner.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(missingOwner.calls.some(call => call.path.endsWith('/withdraw')), false)
  const missingScope = strictHarness({
    withdrawals: [{ ownerId: '10001', sources: [{ source_id: 'inbound:1', generation: 2 }] }],
  })
  assert.equal(await missingScope.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(missingScope.calls.some(call => call.path.endsWith('/withdraw')), false)
})

test('strict v2 relays SA withdrawals first, then admits with protocol_version 2 and the server epoch', async () => {
  const harness = strictHarness({ withdrawals: [STRICT_WITHDRAWAL] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const withdraw = harness.calls.find(call => call.path === '/api/v1/myfish/authority/withdraw')
  assert.ok(withdraw, 'the withdrawal was relayed')
  assert.equal(withdraw.body.subject, 'owner')
  assert.deepEqual(withdraw.body.scope, { allow_self: false, peer_ids: ['qq-group-1'] })
  assert.equal(withdraw.body.sources.length, 1)
  assert.match(withdraw.body.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
  assert.equal(JSON.stringify(withdraw.body).includes('inbound:1'), false)
  assert.equal(JSON.stringify(withdraw.body).includes('ownerId'), false)
  const admit = harness.calls.find(call => call.path === '/api/v1/myfish/authority/admit')
  assert.equal(admit.body.protocol_version, 2)
  assert.equal(admit.body.subject, 'owner', 'the wire subject is the verified OV alias')
  assert.equal('ownerId' in admit.body, false)
  assert.equal(admit.body.sources.length, 1)
  assert.match(admit.body.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
  assert.equal(JSON.stringify(admit.body).includes('inbound:1'), false)
  assert.equal(admit.body.policy_epoch, 8, 'the server epoch after the withdrawal bump, never the SA epoch (3)')
  assert.equal(JSON.stringify(admit.body).includes('ownerId'), false)
  assert.equal(harness.authority.v2Calls, 2, 'initial and post-admission getter both use maintenanceScopeInputsV2')
  assert.equal(harness.authority.v1Calls, 0, 'strict v2 never falls back to maintenanceScopeInputs')
})

test('strict v2 keeps raw private actor/source/thread ids off the v2 wire', async () => {
  const rawSource = 'inbound:qq:10001:private:event:42'
  const privateScope = { allow_self: true, peer_ids: [] }
  const harness = strictHarness({
    scope: privateScope,
    scopeSources: [{ source_id: rawSource, generation: 1 }],
    withdrawals: [{
      ownerId: '10001',
      scope: privateScope,
      sources: [{ source_id: rawSource, generation: 2 }],
    }],
  })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const withdraw = harness.calls.find(call => call.path.endsWith('/withdraw'))
  const admit = harness.calls.find(call => call.path.endsWith('/admit'))
  for (const body of [withdraw.body, admit.body]) {
    assert.equal('ownerId' in body, false)
    assert.deepEqual(body.scope ?? { allow_self: body.allow_self, peer_ids: body.peer_ids },
      { allow_self: true, peer_ids: [] })
    assert.equal(body.subject === undefined || body.subject === 'owner', true)
    assert.equal(body.sources.length, 1)
    assert.match(body.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
    assert.equal(JSON.stringify(body).includes(rawSource), false)
    assert.equal(JSON.stringify(body).includes('inbound:'), false)
    assert.equal(JSON.stringify(body).includes('event:42'), false)
  }
})

test('strict v2 refuses when the V2 getter returns the OV alias instead of the original owner', async () => {
  const harness = strictHarness({ withdrawals: [] })
  harness.authority.maintenanceScopeInputsV2 = () => ({
    subject: 'owner',
    allow_self: true,
    peer_ids: [],
    sources: [{ source_id: 'inbound:1', generation: 1 }],
    policy_epoch: 3,
  })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false, 'no alias substitution is attempted')
})

test('strict v2 rechecks withdrawals after the V2 getter await even on a cached path', async () => {
  const harness = strictHarness({ withdrawals: [] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const beforeWithdraw = harness.calls.filter(call => call.path.endsWith('/withdraw')).length
  const beforeAdmit = harness.calls.filter(call => call.path.endsWith('/admit')).length
  const original = harness.authority.maintenanceScopeInputsV2.bind(harness.authority)
  let injected = false
  harness.authority.maintenanceScopeInputsV2 = sessionId => {
    if (!injected) {
      injected = true
      harness.state.withdrawals.push(structuredClone(STRICT_WITHDRAWAL))
    }
    return original(sessionId)
  }
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.filter(call => call.path.endsWith('/withdraw')).length, beforeWithdraw + 1)
  assert.equal(harness.calls.filter(call => call.path.endsWith('/admit')).length, beforeAdmit)
})

test('strict v2 rejects a withdrawal receipt that lowers epoch or watermark', async () => {
  const harness = strictHarness({ withdrawals: [STRICT_WITHDRAWAL] })
  harness.state.withdrawHandler = () => ({
    ok: true, status: 200,
    result: { withdrawal: { epoch: 6, restore_watermark: 50, applied: true } },
  })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
})

test('strict v2 refuses a live owner that differs from the explicit binding (relay still ran)', async () => {
  const harness = strictHarness({ ownerId: '10002', withdrawals: [STRICT_WITHDRAWAL] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path === '/api/v1/myfish/authority/withdraw'), true)
  assert.equal(harness.calls.some(call => call.path === '/api/v1/myfish/authority/admit'), false)
})

test('strict v2 keeps relaying withdrawals after the live owner is gone, but never admits', async () => {
  const harness = strictHarness({ ownerOk: false, withdrawals: [STRICT_WITHDRAWAL] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path === '/api/v1/myfish/authority/withdraw'), true)
  assert.equal(harness.calls.some(call => call.path === '/api/v1/myfish/authority/admit'), false)
})

test('strict v2 withdrawal failure closes new permits and a later drain retry succeeds', async () => {
  const harness = strictHarness({ withdrawals: [STRICT_WITHDRAWAL] })
  harness.state.withdrawHandler = () => ({ ok: false, status: 500 })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
  harness.state.withdrawHandler = null
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
})

test('strict v2 relays the bound owner but blocks every v2 permit when a valid foreign-owner fact exists', async () => {
  const harness = strictHarness({
    withdrawals: [STRICT_WITHDRAWAL, STRICT_FOREIGN_WITHDRAWAL],
  })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  const withdraws = harness.calls.filter(call => call.path.endsWith('/withdraw'))
  assert.equal(withdraws.length, 1, 'only the bound owner withdrawal is relayed')
  assert.equal(withdraws[0].body.subject, 'owner')
  assert.equal(JSON.stringify(withdraws[0].body).includes('inbound:foreign:1'), false)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
})

test('strict v2 invalidates a cached permit when a foreign-owner fact appears, and recovers after it is gone', async () => {
  const harness = strictHarness({ withdrawals: [] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const admitsBefore = harness.calls.filter(call => call.path.endsWith('/admit')).length
  harness.state.withdrawals.push(structuredClone(STRICT_FOREIGN_WITHDRAWAL))
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.filter(call => call.path.endsWith('/admit')).length, admitsBefore)
  harness.state.withdrawals = []
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  assert.equal(harness.calls.filter(call => call.path.endsWith('/admit')).length, admitsBefore + 1)
})

test('strict v2 fails the whole relay on a malformed foreign-owner record (no partial relay)', async () => {
  const harness = strictHarness({
    withdrawals: [
      STRICT_WITHDRAWAL,
      { ownerId: '10002', scope: null, sources: [] },
    ],
  })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path.endsWith('/withdraw')), false)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
})

test('strict v2 requires the status authority_instance_id', async () => {
  const missing = strictHarness({ withdrawals: [] })
  delete missing.state.status.authority_instance_id
  assert.equal(await missing.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(missing.calls.some(call => call.path.endsWith('/admit')), false)
  const empty = strictHarness({ withdrawals: [], status: { authority_instance_id: '' } })
  assert.equal(await empty.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(empty.calls.some(call => call.path.endsWith('/admit')), false)
})

test('strict v2 accepts applied:false as the legal idempotent withdrawal receipt', async () => {
  const harness = strictHarness({ withdrawals: [STRICT_WITHDRAWAL] })
  harness.state.withdrawHandler = () => ({
    ok: true, status: 200,
    result: { withdrawal: { epoch: 7, restore_watermark: 100, applied: false } },
  })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const admit = harness.calls.find(call => call.path.endsWith('/admit'))
  assert.equal(admit.body.policy_epoch, 7)
})

test('strict v2 rejects a non-boolean applied receipt', async () => {
  const harness = strictHarness({ withdrawals: [STRICT_WITHDRAWAL] })
  harness.state.withdrawHandler = () => ({
    ok: true, status: 200,
    result: { withdrawal: { epoch: 7, restore_watermark: 100, applied: ['inbound:1'] } },
  })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
})

test('strict v2 allows empty sources for an explicit scope but not a null scope', async () => {
  const scoped = {
    ownerId: '10001',
    scope: { allow_self: true, peer_ids: [] },
    sources: [],
  }
  const harness = strictHarness({ withdrawals: [scoped] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const withdraw = harness.calls.find(call => call.path.endsWith('/withdraw'))
  assert.deepEqual(withdraw.body.sources, [])
  assert.deepEqual(withdraw.body.scope, { allow_self: true, peer_ids: [] })

  const frozen = strictHarness({
    withdrawals: [{ ownerId: '10001', scope: null, sources: [] }],
  })
  assert.equal(await frozen.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(frozen.calls.some(call => call.path.endsWith('/withdraw')), false)
})

test('strict v2 requires the exact post-read epoch/watermark from the withdrawal receipt', async () => {
  const harness = strictHarness({ withdrawals: [STRICT_WITHDRAWAL] })
  harness.state.withdrawHandler = () => ({
    ok: true, status: 200,
    result: { withdrawal: { epoch: 8, restore_watermark: 200, applied: true } },
  })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
})

test('strict v2 time-of-check: a withdrawal appearing during admission kills the permit', async () => {
  const harness = strictHarness({ withdrawals: [] })
  const wire = harness.wire
  const original = wire.fetchJSON.bind(wire)
  wire.fetchJSON = async (path, init = {}) => {
    if (path === '/api/v1/myfish/authority/admit') {
      harness.state.withdrawals.push(structuredClone(STRICT_WITHDRAWAL))
    }
    return original(path, init)
  }
  harness.strict.attachClient(() => wire)
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.permits.stats().cached, 0)
})

test('strict v2 uses a changed server epoch for the next admission and drops the old cache key', async () => {
  const harness = strictHarness({ withdrawals: [] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  harness.state.status.policy_epoch = 8
  harness.state.status.restore_watermark = 200
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const epochs = harness.calls.filter(call => call.path.endsWith('/admit')).map(call => call.body.policy_epoch)
  assert.deepEqual(epochs, [7, 8])
})

test('strict v2 ignores volatile revision churn from its own admissions', async () => {
  const harness = strictHarness({ withdrawals: [] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  assert.equal(harness.state.status.revision > 1, true, 'the mock admission advanced revision')
  harness.state.status.revision += 5
  // The tag is unchanged, so the cached tag is still valid and no new
  // admission is spent.
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  assert.equal(harness.calls.filter(call => call.path.endsWith('/admit')).length, 1)
})

test('strict v2 detects a new authority instance and replays withdrawals', async () => {
  const harness = strictHarness({ withdrawals: [STRICT_WITHDRAWAL] })
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const before = harness.calls.filter(call => call.path.endsWith('/withdraw')).length
  assert.equal(before, 1)
  harness.state.status.authority_instance_id = 'inst-2'
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), 'p-v2')
  const after = harness.calls.filter(call => call.path.endsWith('/withdraw')).length
  assert.equal(after, 2, 'the withdrawal is replayed on the new authority instance')
  const epochs = harness.calls.filter(call => call.path.endsWith('/admit')).map(call => call.body.policy_epoch)
  assert.deepEqual(epochs, [8, 9])
})

test('strict v2 refuses when maintenanceScopeInputsV2 is absent (no v1 fallback)', async () => {
  const harness = strictHarness({ withdrawals: [] })
  delete harness.authority.maintenanceScopeInputsV2
  assert.equal(await harness.permits.permitFor('dsh-1', 'read'), null)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
  assert.equal(harness.authority.v1Calls, 0)
})
