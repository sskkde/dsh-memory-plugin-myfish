/**
 * Server-side permit acquisition for the memory plugin (package B).
 *
 * Covers: authority tuple relay (subject/scope/sources/epoch), admission
 * caching per scope+family, denied admissions yield no permit, TTL reuse,
 * family mapping for gated ops, and the late-bound wire so admissions ride
 * the brokered client.
 */

import assert from 'node:assert/strict'
import { test } from 'node:test'

import { createAuthorityPermits, permitFamilyFor } from '../src/myfish/permit.mjs'

function makeAuthority(inputs) {
  return {
    maintenanceScopeInputs(sessionId) {
      return typeof inputs === 'function' ? inputs(sessionId) : inputs
    },
  }
}

function makeWire(handler) {
  const calls = []
  return {
    calls,
    fetchJSON: async (path, init = {}, options = {}) => {
      calls.push({ path, method: init.method ?? 'GET', body: init.body ? JSON.parse(init.body) : null })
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

test('permitFor relays the authority tuple and caches per scope+family', async () => {
  const wire = makeWire(() => ({ ok: true, status: 200, result: { admission: { permit_id: 'p-1', expires_at: 1 } } }))
  const permits = createAuthorityPermits({ authority: makeAuthority(GROUP_INPUTS), now: () => 1_000 })
  permits.attachBrokerClient(() => wire)
  const first = await permits.permitFor('session-1', 'read')
  assert.equal(first, 'p-1')
  const second = await permits.permitFor('session-1', 'read')
  assert.equal(second, 'p-1')
  assert.equal(wire.calls.length, 1, 'cached permit must not re-admit')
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
  const permits = createAuthorityPermits({ authority: makeAuthority(GROUP_INPUTS), now: () => 1_000 })
  permits.attachBrokerClient(() => wire)
  const permit = await permits.permitFor('session-1', 'read')
  assert.equal(permit, null)
  assert.equal(permits.stats().cached, 0)
})

test('expired cache re-admits and a changed scope tuple re-admits', async () => {
  let clock = 1_000
  const wire = makeWire(() => ({ ok: true, status: 200, result: { admission: { permit_id: `p-${clock}` } } }))
  let inputs = { ...GROUP_INPUTS }
  const permits = createAuthorityPermits({
    authority: makeAuthority(() => inputs),
    now: () => clock,
    ttlMs: 5_000,
  })
  permits.attachBrokerClient(() => wire)
  assert.equal(await permits.permitFor('s', 'read'), 'p-1000')
  clock = 7_000
  assert.equal(await permits.permitFor('s', 'read'), 'p-7000', 'expired cache re-admits')
  clock = 7_100
  inputs = { ...GROUP_INPUTS, peer_ids: ['qq-group-30001'] }
  assert.equal(await permits.permitFor('s', 'read'), 'p-7100', 'scope change re-admits')
  assert.equal(wire.calls.length, 3)
})

test('authority without maintenanceScopeInputs disables acquisition', async () => {
  const wire = makeWire(() => ({ ok: true, result: { admission: { permit_id: 'x' } } }))
  const permits = createAuthorityPermits({ authority: makeAuthority(null), now: () => 1_000 })
  permits.attachBrokerClient(() => wire)
  assert.equal(await permits.permitFor('s', 'read'), null)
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

test('commit family requests extract+merge purposes', async () => {
  const wire = makeWire(() => ({ ok: true, status: 200, result: { admission: { permit_id: 'p-c' } } }))
  const permits = createAuthorityPermits({ authority: makeAuthority(GROUP_INPUTS), now: () => 1_000 })
  permits.attachBrokerClient(() => wire)
  assert.equal(await permits.permitFor('s', 'commit'), 'p-c')
  assert.deepEqual(wire.calls[0].body.purposes, ['extract', 'merge'])
})
