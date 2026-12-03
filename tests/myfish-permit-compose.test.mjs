/**
 * Composition regression for the permit wiring in the plugin root (package B).
 *
 * This boots the real `apply()` composition: activation, late authority,
 * permit manager, broker and broker client, with the HTTP transport stubbed.
 * It covers the two composition defects that helper-only tests cannot see:
 *   1. the permit manager must exist even when the SA authority registers
 *      after `apply` (activation is not ready at apply time);
 *   2. admissions must flow through the composed broker client — a bound
 *      fetch stub that only returns the client object never sends.
 *
 * Default-off behaviour is asserted alongside strict mode. The test needs the
 * host peer packages that index.mjs imports (`@deepseek-ai/dsh-mcp-client`,
 * `@deepseek-ai/dsh-skill-filesystem`); when they are not installed the test
 * is skipped with the import error rather than masking the composition.
 */

import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

let plugin = null
let importError = null
try {
  plugin = await import('../index.mjs')
} catch (error) {
  importError = error
}

const READ = '/api/v1/content/read?uri=viking://user/owner/memories/preferences/x.md'
const skip = plugin === null ? `index.mjs host deps unavailable: ${importError?.message ?? 'unknown error'}` : false

function makeContext() {
  const provided = new Map()
  const effects = []
  return {
    logger: { info() {}, warn() {}, debug() {}, error() {} },
    get: name => provided.get(name),
    provide: (name, value) => provided.set(name, value),
    effect: callback => effects.push(callback),
    on() {},
    plugin() {},
    _provided: provided,
    _dispose() {
      for (const callback of effects.reverse()) {
        try {
          const dispose = callback()
          if (typeof dispose === 'function') dispose()
        } catch { /* test cleanup */ }
      }
    },
  }
}

function authorityFixture(scopeInputs, { ownerId = 'owner' } = {}) {
  return {
    currentOwner: () => ({ ok: true, owner_id: ownerId, policy_epoch: 0 }),
    audienceOf: () => 'owner_private',
    sourceState: () => ({ denied: false, generation: 0, revision: null }),
    sentReceipt: () => ({ ok: false, code: 'RECEIPT_NOT_SENT' }),
    memoryScopeOfSession: () => ({ kind: 'scoped', allow_self: true, peer_ids: [] }),
    maintenanceScopeInputs: sessionId => scopeInputs(sessionId),
    maintenanceScopeInputsV2: sessionId => scopeInputs(sessionId),
    maintenanceWithdrawals: () => [],
  }
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { 'content-type': 'application/json' } })
}

function installFetch({ admit = () => ({ permit_id: 'p-compose-1' }), status = null } = {}) {
  const requests = []
  const previous = globalThis.fetch
  globalThis.fetch = async (url, init = {}) => {
    const request = {
      url: String(url),
      method: init.method ?? 'GET',
      headers: { ...(init.headers ?? {}) },
      body: typeof init.body === 'string' ? init.body : null,
    }
    requests.push(request)
    if (request.url.endsWith('/api/v1/myfish/authority/status')) {
      return jsonResponse({ status: 'ok', result: status ?? {
        protocol_version: 2, healthy: true, policy_epoch: 7, restore_watermark: 100,
        authority_instance_id: 'compose-inst-1', revision: 1,
      } })
    }
    if (request.url.endsWith('/api/v1/myfish/authority/admit')) {
      return jsonResponse({ status: 'ok', result: { admission: admit(JSON.parse(request.body)) } })
    }
    return jsonResponse({ status: 'ok', result: {} })
  }
  return { requests, restore: () => { globalThis.fetch = previous } }
}

function boot({ authorityAtApply = null, authorityAdmission = true, subjectBinding = undefined } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'myfish-compose-'))
  const ctx = makeContext()
  if (authorityAtApply !== null) ctx._provided.set('myFishMemoryAuthority', authorityAtApply)
  plugin.apply(ctx, {
    endpoint: 'http://ov.invalid',
    apiKey: 'test-key',
    account: 'default',
    user: 'owner',
    authMode: 'trusted',
    myFish: {
      stateDir: join(dir, 'state'),
      now: () => 1_000,
      ...(authorityAdmission ? { authorityAdmission: true } : {}),
      ...(subjectBinding === undefined ? {} : { authoritySubjectBinding: subjectBinding }),
    },
  })
  const runtime = ctx._provided.get('openvikingMemory')
  assert.ok(runtime, 'apply must provide the runtime')
  return {
    ctx,
    runtime,
    dir,
    cleanup() {
      runtime.stopDrainer()
      ctx._dispose()
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

test('strict composition: a late SA authority starts admitting without re-apply and the permit rides the wire', { skip }, async t => {
  const inputs = {
    subject: 'owner',
    allow_self: true,
    peer_ids: [],
    sources: [{ source_id: 'inbound:compose-1', generation: 1 }],
    policy_epoch: 0,
  }
  const transport = installFetch()
  const booted = boot()
  t.after(() => { transport.restore(); booted.cleanup() })
  try {
    // Apply-time floor: no authority yet, so memory ops are denied.
    const floor = await booted.runtime.client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-compose' })
    assert.equal(floor.ok, false)
    assert.equal(floor.error.code, 'MYFISH_VIEW_DENIED')
    // The authority arrives late; no re-apply, no restart.
    booted.ctx._provided.set('myFishMemoryAuthority', authorityFixture(sessionId => {
      assert.equal(sessionId, 'dsh-real-compose', 'permit lookup must use the DSH session id')
      return inputs
    }))
    const read = await booted.runtime.client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-compose' })
    assert.equal(read.ok, true, `strict read must succeed: ${JSON.stringify(read.error ?? null)}`)
    const admission = transport.requests.find(request => request.url.endsWith('/api/v1/myfish/authority/admit'))
    assert.ok(admission, 'the admission must reach the transport through the broker client')
    assert.deepEqual(JSON.parse(admission.body), {
      subject: 'owner',
      purposes: ['read'],
      allow_self: true,
      peer_ids: [],
      sources: [{ source_id: 'inbound:compose-1', generation: 1 }],
      policy_epoch: 0,
    })
    // The same trusted identity the admission endpoint will verify is on the wire.
    assert.equal(admission.headers.Authorization, 'Bearer test-key')
    assert.equal(admission.headers['X-OpenViking-User'], 'owner')
    const storage = transport.requests.find(request => request.url === `http://ov.invalid${READ}`)
    assert.ok(storage, 'the storage read must reach the transport')
    assert.equal(storage.headers['X-MyFish-Permit'], 'p-compose-1')
    assert.equal(transport.requests.some(request => request.url.endsWith('/api/v1/myfish/authority/status')), false)
    assert.equal(transport.requests.some(request => request.url.endsWith('/api/v1/myfish/authority/withdraw')), false)
  } finally {
    transport.restore()
  }
})

test('strict composition: an SA subject that is not the OV-verified user fails closed before admission', { skip }, async t => {
  const transport = installFetch()
  const authority = authorityFixture(() => ({
    subject: 'qq-owner-200000001',
    allow_self: true,
    peer_ids: [],
    sources: [],
    policy_epoch: 0,
  }))
  const booted = boot({ authorityAtApply: authority })
  t.after(() => { transport.restore(); booted.cleanup() })
  try {
    const read = await booted.runtime.client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-compose' })
    assert.equal(read.ok, false)
    assert.equal(read.error.code, 'MYFISH_PERMIT_UNAVAILABLE')
    assert.equal(transport.requests.some(request => request.url.endsWith('/api/v1/myfish/authority/admit')), false)
    assert.equal(transport.requests.some(request => request.url === `http://ov.invalid${READ}`), false)
  } finally {
    transport.restore()
  }
})

test('default-off composition: no permit manager, no admission, upstream-shaped wire', { skip }, async t => {
  const transport = installFetch()
  const authority = authorityFixture(() => ({
    subject: 'owner',
    allow_self: true,
    peer_ids: [],
    sources: [],
    policy_epoch: 0,
  }))
  const booted = boot({ authorityAtApply: authority, authorityAdmission: false })
  t.after(() => { transport.restore(); booted.cleanup() })
  try {
    const read = await booted.runtime.client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-compose' })
    assert.equal(read.ok, true)
    assert.equal(transport.requests.some(request => request.url.endsWith('/api/v1/myfish/authority/admit')), false)
    assert.equal(transport.requests.some(request => request.url.endsWith('/api/v1/myfish/authority/status')), false)
    assert.equal(transport.requests.some(request => request.url.endsWith('/api/v1/myfish/authority/withdraw')), false)
    const storage = transport.requests.find(request => request.url === `http://ov.invalid${READ}`)
    assert.ok(storage)
    assert.equal(storage.headers['X-MyFish-Permit'], undefined)
  } finally {
    transport.restore()
  }
})

test('strict v2 composition: status v2, server epoch, then permit on the wire', { skip }, async t => {
  const transport = installFetch()
  const authority = authorityFixture(() => ({
    subject: '10001',
    allow_self: true,
    peer_ids: [],
    sources: [{ source_id: 'inbound:compose-v2', generation: 1 }],
    policy_epoch: 3,
  }), { ownerId: '10001' })
  const booted = boot({
    authorityAtApply: authority,
    subjectBinding: { ownerId: '10001', subject: 'owner' },
  })
  t.after(() => { transport.restore(); booted.cleanup() })
  try {
    const read = await booted.runtime.client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-compose' })
    assert.equal(read.ok, true, `strict v2 read must succeed: ${JSON.stringify(read.error ?? null)}`)
    const admission = transport.requests.find(request => request.url.endsWith('/api/v1/myfish/authority/admit'))
    assert.ok(admission)
    const body = JSON.parse(admission.body)
    assert.equal(body.protocol_version, 2)
    assert.equal(body.policy_epoch, 7, 'server epoch, not the SA epoch 3')
    assert.equal(body.subject, 'owner', 'outbound body uses the verified OV alias')
    assert.equal('ownerId' in body, false)
    assert.equal(JSON.stringify(body).includes('10001'), false, 'SA owner never reaches the v2 wire')
    assert.match(body.sources[0].source_id, /^mf:v2:[0-9a-f]{64}$/u)
    assert.equal(JSON.stringify(body).includes('inbound:compose-v2'), false)
    const storage = transport.requests.find(request => request.url === `http://ov.invalid${READ}`)
    assert.equal(storage.headers['X-MyFish-Permit'], 'p-compose-1')
  } finally {
    transport.restore()
  }
})

test('strict v2 composition: legacy server status refuses before admission', { skip }, async t => {
  const transport = installFetch({ status: { healthy: true, policy_epoch: 7 } })
  const authority = authorityFixture(() => ({
    subject: '10001', allow_self: true, peer_ids: [],
    sources: [{ source_id: 'inbound:compose-v2', generation: 1 }], policy_epoch: 3,
  }), { ownerId: '10001' })
  const booted = boot({ authorityAtApply: authority, subjectBinding: { ownerId: '10001', subject: 'owner' } })
  t.after(() => { transport.restore(); booted.cleanup() })
  try {
    const read = await booted.runtime.client.fetchJSON(READ, {}, { dshSessionId: 'dsh-real-compose' })
    assert.equal(read.ok, false)
    assert.equal(read.error.code, 'MYFISH_PERMIT_UNAVAILABLE')
    assert.equal(transport.requests.some(request => request.url.endsWith('/api/v1/myfish/authority/admit')), false)
    assert.equal(transport.requests.some(request => request.url === `http://ov.invalid${READ}`), false)
  } finally {
    transport.restore()
  }
})
