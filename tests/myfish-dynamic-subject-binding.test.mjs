/**
 * Dynamic subject binding for strict v2 memory permits (docs #41 / T03).
 *
 * Covers: static `ownerId` + `subject` zero regression, the subject-only
 * dynamic binding resolved from the controlled `authority().currentOwner()`,
 * fail-closed when the owner is unbound, rejection of pure-numeric subjects,
 * the existing foreign-owner withdrawal guard on a bound subject, and the
 * wire-isolation guarantee (no raw QQ owner/source ids reach OpenViking).
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'

import { createAuthorityPermits } from '../src/myfish/permit.mjs'
import {
  createStrictAuthority,
  normalizeDynamicSubjectBinding,
  normalizeSubjectBinding,
} from '../src/myfish/strict-authority.mjs'

const OWNER_ID = '10001'
const OTHER_OWNER_ID = '10002'
const OPAQUE_SUBJECT = 'ov-owner-alias'
const RAW_SOURCE = 'inbound:qq:10001:private:event:1'
const GROUP_SCOPE = { allow_self: false, peer_ids: ['qq-group-1'] }

const OWN_WITHDRAWAL = {
  ownerId: OWNER_ID,
  scope: GROUP_SCOPE,
  sources: [{ source_id: RAW_SOURCE, generation: 2 }],
}

const FOREIGN_WITHDRAWAL = {
  ownerId: OTHER_OWNER_ID,
  scope: { allow_self: false, peer_ids: ['qq-group-2'] },
  sources: [{ source_id: 'inbound:qq:10002:private:event:2', generation: 2 }],
}

function makeHarness({
  binding = normalizeDynamicSubjectBinding({ subject: OPAQUE_SUBJECT }),
  owner = { ok: true, owner_id: OWNER_ID, policy_epoch: 3 },
  withdrawals = [],
  status = {},
  withdrawHandler = null,
  verifiedSubject = OPAQUE_SUBJECT,
  scope = GROUP_SCOPE,
  scopeSources = [{ source_id: RAW_SOURCE, generation: 1 }],
} = {}) {
  const state = {
    owner: structuredClone(owner),
    withdrawals: structuredClone(withdrawals),
    status: {
      protocol_version: 2,
      healthy: true,
      policy_epoch: 7,
      restore_watermark: 100,
      authority_instance_id: 'dynamic-inst-1',
      revision: 1,
      ...status,
    },
    withdrawHandler,
    verifiedSubject,
    scope,
    scopeSources: scopeSources.map(entry => ({ ...entry })),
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
        state.status.policy_epoch += 1
        state.status.restore_watermark += 100
        state.status.revision += 1
        return {
          ok: true,
          status: 200,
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
        state.status.revision += 1
        return { ok: true, status: 200, result: { admission: { permit_id: 'p-dynamic' } } }
      }
      return { ok: true, status: 200, result: {} }
    },
  }
  const authority = {
    state,
    currentOwner() {
      return structuredClone(state.owner)
    },
    maintenanceWithdrawals() {
      return state.withdrawals.map(record => structuredClone(record))
    },
    maintenanceScopeInputs() {
      throw new Error('strict v2 must not use maintenanceScopeInputs')
    },
    maintenanceScopeInputsV2() {
      const current = state.owner
      return {
        subject: current.ok === true ? current.owner_id : '',
        allow_self: state.scope.allow_self,
        peer_ids: [...state.scope.peer_ids],
        sources: state.scopeSources.map(entry => ({ ...entry })),
        policy_epoch: 3,
      }
    },
  }
  const strict = createStrictAuthority({
    authority,
    binding,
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

test('normalizeDynamicSubjectBinding accepts only an explicit opaque subject with an omitted/empty ownerId', () => {
  assert.deepEqual(
    normalizeDynamicSubjectBinding({ subject: ' owner-alias ' }),
    { mode: 'dynamic', subject: 'owner-alias' },
  )
  assert.deepEqual(
    normalizeDynamicSubjectBinding({ subject: 'owner-alias', ownerId: '' }),
    { mode: 'dynamic', subject: 'owner-alias' },
  )
  assert.deepEqual(
    normalizeDynamicSubjectBinding({ subject: 'owner-alias', ownerId: '   ' }),
    { mode: 'dynamic', subject: 'owner-alias' },
  )
  assert.equal(normalizeDynamicSubjectBinding({ subject: 'owner-alias', ownerId: OWNER_ID }), null)
  assert.equal(normalizeDynamicSubjectBinding({ subject: 'owner-alias', ownerId: null }), null)
  assert.equal(normalizeDynamicSubjectBinding({ subject: 'owner-alias', ownerId: 10001 }), null)
  assert.equal(normalizeDynamicSubjectBinding({ subject: '200000001', ownerId: '' }), null)
  assert.equal(normalizeDynamicSubjectBinding({ ownerId: '' }), null)
  assert.equal(normalizeDynamicSubjectBinding(null), null)
})

test('static ownerId + subject binding keeps the existing v2 permit flow (zero regression)', async () => {
  const binding = normalizeSubjectBinding({ ownerId: OWNER_ID, subject: OPAQUE_SUBJECT })
  assert.deepEqual(binding, { ownerId: OWNER_ID, subject: OPAQUE_SUBJECT })
  const harness = makeHarness({ binding })
  assert.equal(harness.strict.snapshot().bindingMode, 'static')
  assert.equal(await harness.permits.permitFor('dsh-static', 'read'), 'p-dynamic')
  const admit = harness.calls.find(call => call.path === '/api/v1/myfish/authority/admit')
  assert.ok(admit)
  assert.equal(admit.body.subject, OPAQUE_SUBJECT)
  assert.equal(admit.body.protocol_version, 2)
  assert.equal(JSON.stringify(admit.body).includes(OWNER_ID), false)
})

test('dynamic subject binding resolves the current owner and issues a v2 permit after binding', async () => {
  const harness = makeHarness()
  assert.equal(harness.strict.snapshot().bindingMode, 'dynamic')
  assert.equal(await harness.permits.permitFor('dsh-dynamic', 'read'), 'p-dynamic')
  const admit = harness.calls.find(call => call.path === '/api/v1/myfish/authority/admit')
  assert.ok(admit, 'the dynamic owner must reach the admission endpoint')
  assert.equal(admit.body.subject, OPAQUE_SUBJECT, 'only the opaque OV subject is sent')
  assert.equal(admit.body.protocol_version, 2)
  assert.equal(admit.body.policy_epoch, 7, 'the server epoch is used')
  assert.equal('ownerId' in admit.body, false)
  assert.match(admit.body.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
})

test('dynamic subject binding fails closed before any wire call while OWNER_UNBOUND', async () => {
  const harness = makeHarness({ owner: { ok: false, code: 'OWNER_UNBOUND' } })
  assert.equal(await harness.permits.permitFor('dsh-unbound', 'read'), null)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
  assert.equal(harness.calls.some(call => call.path.endsWith('/withdraw')), false)
  assert.equal(harness.calls.length, 0, 'no protocol work is spent without a bound owner')
  // A later binding (runtime promotion) starts admitting without a re-apply.
  harness.state.owner = { ok: true, owner_id: OWNER_ID, policy_epoch: 3 }
  assert.equal(await harness.permits.permitFor('dsh-unbound', 'read'), 'p-dynamic')
})

test('a pure-numeric subject is never accepted as an opaque dynamic binding', () => {
  assert.equal(normalizeDynamicSubjectBinding({ subject: '200000001' }), null)
  assert.equal(normalizeDynamicSubjectBinding({ subject: '10001', ownerId: '' }), null)
  assert.equal(normalizeSubjectBinding({ ownerId: OWNER_ID, subject: '200000001' }), null)
})

test('dynamic subject binding relays its own withdrawal but blocks permits on a foreign-owner fact', async () => {
  const harness = makeHarness({ withdrawals: [OWN_WITHDRAWAL, FOREIGN_WITHDRAWAL] })
  assert.equal(await harness.permits.permitFor('dsh-foreign', 'read'), null)
  const withdraws = harness.calls.filter(call => call.path === '/api/v1/myfish/authority/withdraw')
  assert.equal(withdraws.length, 1, 'only the current owner withdrawal is relayed')
  assert.equal(withdraws[0].body.subject, OPAQUE_SUBJECT)
  assert.match(withdraws[0].body.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
  assert.equal(harness.calls.some(call => call.path.endsWith('/admit')), false)
})

test('a dynamic owner rebind turns the previous owner withdrawals into the foreign guard', async () => {
  const harness = makeHarness({ withdrawals: [OWN_WITHDRAWAL] })
  assert.equal(await harness.permits.permitFor('dsh-rebind', 'read'), 'p-dynamic')
  const admitsBefore = harness.calls.filter(call => call.path.endsWith('/admit')).length
  harness.state.owner = { ok: true, owner_id: OTHER_OWNER_ID, policy_epoch: 3 }
  assert.equal(await harness.permits.permitFor('dsh-rebind', 'read'), null)
  assert.equal(
    harness.calls.filter(call => call.path.endsWith('/admit')).length,
    admitsBefore,
    'no new permit may cross an owner rebind',
  )
})

test('dynamic v2 wire bodies never carry the raw QQ owner id or raw source ids', async () => {
  const harness = makeHarness({ withdrawals: [OWN_WITHDRAWAL] })
  assert.equal(await harness.permits.permitFor('dsh-wire', 'read'), 'p-dynamic')
  const bodies = harness.calls.filter(call => call.body !== null).map(call => call.body)
  assert.ok(bodies.some(body => 'protocol_version' in body), 'an admission was sent')
  assert.ok(bodies.some(body => 'scope' in body), 'a withdrawal was relayed')
  for (const body of bodies) {
    const serialized = JSON.stringify(body)
    assert.equal(serialized.includes(OWNER_ID), false, `raw owner id leaked: ${serialized}`)
    assert.equal(serialized.includes('inbound:'), false, `raw source id leaked: ${serialized}`)
  }
  const admit = harness.calls.find(call => call.path === '/api/v1/myfish/authority/admit')
  assert.equal(admit.body.subject, OPAQUE_SUBJECT)
  assert.match(admit.body.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
})

test('plugin control snapshot carries the non-secret binding shape for the host five-layer audit', async (t) => {
  const { mkdtempSync, rmSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  let plugin
  try {
    plugin = await import('../index.mjs')
  } catch (error) {
    t.skip(`index.mjs host deps unavailable: ${error?.message ?? error}`)
    return
  }
  const dir = mkdtempSync(join(tmpdir(), 'myfish-subject-snapshot-'))
  const provided = new Map()
  const effects = []
  const ctx = {
    logger: { info() {}, warn() {}, debug() {}, error() {} },
    get: name => provided.get(name),
    provide: (name, value) => provided.set(name, value),
    effect: callback => effects.push(callback),
    on() {},
    plugin() {},
  }
  const previousFetch = globalThis.fetch
  globalThis.fetch = async (url) => {
    const result = String(url).endsWith('/api/v1/myfish/authority/status')
      ? { protocol_version: 2, healthy: true, policy_epoch: 7, restore_watermark: 100, authority_instance_id: 'snapshot-inst-1', revision: 1 }
      : {}
    return new Response(JSON.stringify({ status: 'ok', result }), {
      status: 200, headers: { 'content-type': 'application/json' },
    })
  }
  try {
    plugin.apply(ctx, {
      endpoint: 'http://ov.invalid',
      apiKey: 'test-key',
      account: 'default',
      user: OPAQUE_SUBJECT,
      authMode: 'trusted',
      myFish: {
        stateDir: join(dir, 'state'),
        now: () => 1_000,
        authorityAdmission: true,
        authoritySubjectBinding: { subject: OPAQUE_SUBJECT },
      },
    })
    const runtime = provided.get('openvikingMemory')
    assert.ok(runtime, 'apply must provide the runtime')
    try {
      const snapshot = await runtime.getControlSnapshot()
      assert.equal(snapshot.subjectBindingMode, 'dynamic')
      assert.equal(snapshot.authorityAdmission, true)
      assert.deepEqual(snapshot.authoritySubjectBinding, { mode: 'dynamic', subject: OPAQUE_SUBJECT })
      assert.equal(JSON.stringify(snapshot.authoritySubjectBinding).includes(OWNER_ID), false)
    } finally {
      runtime.stopDrainer()
      for (const callback of effects.reverse()) {
        try {
          const dispose = callback()
          if (typeof dispose === 'function') dispose()
        } catch { /* test cleanup */ }
      }
    }
  } finally {
    globalThis.fetch = previousFetch
    rmSync(dir, { recursive: true, force: true })
  }
})
