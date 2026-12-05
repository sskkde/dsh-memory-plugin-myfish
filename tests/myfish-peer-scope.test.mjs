import assert from "node:assert/strict";
import { test } from "node:test";

import { OpenVikingClient } from "../client.mjs";
import {
  effectiveMemoryScope,
  memoryPolicyFor,
  normalizeMemoryScope,
  refreshedEffectiveScope,
  refreshedMemoryScope,
  sessionMemoryScope,
} from "../src/myfish/memory-scope.mjs";

test("group scope normalizes to one explicit peer and a peer-only policy", () => {
  const scope = normalizeMemoryScope({
    kind: "scoped",
    allow_self: false,
    peer_ids: ["qq-group-20001"],
  });
  assert.deepEqual(scope, {
    kind: "scoped",
    allow_self: false,
    peer_ids: ["qq-group-20001"],
    allow_read: true,
    allow_capture: true,
  });
  assert.deepEqual(memoryPolicyFor(scope), {
    self: { enabled: false },
    peer: { enabled: true },
    memory_types: ["profile", "preferences", "entities", "events", "experiences", "trajectories"],
  });
});

test("private scope keeps self and disables peer extraction", () => {
  const scope = normalizeMemoryScope({ kind: "scoped", allow_self: true, peer_ids: [] });
  assert.deepEqual(memoryPolicyFor(scope), {
    self: { enabled: true },
    peer: { enabled: false },
  });
});

test("none stays none; malformed scope fails closed to none, never self", () => {
  assert.deepEqual(normalizeMemoryScope({ kind: "none" }), { kind: "none" });
  for (const raw of [
    { kind: "scoped", allow_self: false, peer_ids: ["../self"] },
    { kind: "scoped", allow_self: false, peer_ids: [] },
    { kind: "scoped", allow_self: "yes", peer_ids: ["p"] },
    { kind: "other" },
  ]) {
    assert.deepEqual(normalizeMemoryScope(raw), { kind: "none" });
  }
});

test("ensureSession carries memory_policy on the wire", async () => {
  const client = new OpenVikingClient({
    endpoint: "http://127.0.0.1:1",
    requestTimeoutMs: 1000,
  });
  let body = null;
  client.fetchJSON = async (_path, init) => {
    body = JSON.parse(init.body);
    return { ok: true };
  };
  await client.ensureSessionResult("s1", "", { self: { enabled: false }, peer: { enabled: true } });
  assert.deepEqual(body, {
    session_id: "s1",
    memory_policy: { self: { enabled: false }, peer: { enabled: true } },
  });
});

test("commit carries the same memory_policy override", async () => {
  const client = new OpenVikingClient({
    endpoint: "http://127.0.0.1:1",
    requestTimeoutMs: 1000,
  });
  let body = null;
  client.fetchJSON = async (_path, init) => {
    body = JSON.parse(init.body);
    return { ok: true };
  };
  await client.commitSession("s1", "", {
    memoryPolicy: { self: { enabled: false }, peer: { enabled: true } },
  });
  assert.deepEqual(body, {
    keep_recent_count: 0,
    memory_policy: { self: { enabled: false }, peer: { enabled: true } },
  });
});

test("worker preset and task scope are disabled; unregistered stays upstream only without myfish", () => {
  assert.deepEqual(sessionMemoryScope({ id: "w", header: { agentPreset: "dsh-superagent-worker" } }, () => null), { kind: "none" });
  assert.deepEqual(sessionMemoryScope({ id: "s" }, () => ({ kind: "none" })), { kind: "none" });
  assert.equal(sessionMemoryScope({ id: "s" }, () => null), null);
  assert.deepEqual(sessionMemoryScope({ id: "s" }, () => ({ kind: "scoped", allow_self: false, peer_ids: ["qq-group-1"] })), {
    kind: "scoped", allow_self: false, peer_ids: ["qq-group-1"], allow_read: true, allow_capture: true,
  });
  // Upstream plugin (no myfish broker): an unregistered Session has no scope at all.
  assert.equal(effectiveMemoryScope({ id: "s" }, () => null, false), null);
  // Myfish active: unregistered authority must fail closed, never the actor/self view.
  assert.deepEqual(effectiveMemoryScope({ id: "s" }, () => null, true), { kind: "none" });
  assert.deepEqual(effectiveMemoryScope({ id: "s" }, () => ({ kind: "bogus" }), true), { kind: "none" });
  assert.deepEqual(effectiveMemoryScope({ id: "s" }, () => null, true), refreshedEffectiveScope(null, null, true));
});

test("missing authority after scoping fails closed instead of falling back", () => {
  const scoped = { kind: "scoped", allow_self: false, peer_ids: ["qq-group-1"] };
  assert.deepEqual(refreshedMemoryScope(scoped, null), { kind: "none" });
  assert.deepEqual(refreshedMemoryScope(scoped, undefined), { kind: "none" });
  assert.equal(refreshedMemoryScope(null, null), null);
  assert.deepEqual(refreshedMemoryScope(scoped, scoped), {
    ...scoped, allow_read: true, allow_capture: true,
  });
  // Myfish active: a still-unregistered Session is disabled on refresh too.
  assert.deepEqual(refreshedEffectiveScope(null, null, true), { kind: "none" });
  assert.equal(refreshedEffectiveScope(null, null, false), null);
  assert.deepEqual(refreshedEffectiveScope(scoped, null, true), { kind: "none" });
});
