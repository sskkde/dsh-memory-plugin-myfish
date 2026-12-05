import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { OpenVikingRuntime } from "../runtime.mjs";
import { resolveConfig } from "../config.mjs";
import { normalizeMemoryScope, sessionMemoryScope } from "../src/myfish/memory-scope.mjs";

const silent = { debug() {}, info() {}, warn() {}, error() {} };
const scoped = (overrides = {}) => ({
  kind: "scoped",
  allow_self: true,
  peer_ids: [],
  ...overrides,
});
const userMessage = (text = "请回忆我的偏好") => [{
  id: "msg-user-1",
  role: "user",
  source: { kind: "user" },
  content: [{ type: "text", text }],
}];
const userEvent = (id = "msg-u1", text = "这是一条真实用户消息") => ({
  type: "user/message",
  data: { id, role: "user", source: { kind: "user" }, content: [{ type: "text", text }] },
});
const agentFor = (id, header = {}) => ({
  session: { id, header, ownEvents: () => [] },
  inbox: { nextTurn: [], nextStep: [] },
});

function recordingClient() {
  const calls = [];
  const fetches = [];
  const client = {
    calls,
    fetches,
    async healthResult() { calls.push("health"); return { ok: true, status: 200 }; },
    async ensureSessionResult(id) { calls.push(`ensure:${id}`); return { ok: true, status: 200, result: {} }; },
    async getSession(id) { calls.push(`meta:${id}`); return { pending_tokens: 5000 }; },
    async addMessage(id) { calls.push(`message:${id}`); return { ok: true, status: 200, result: {} }; },
    async commitSession(id) { calls.push(`commit:${id}`); return { ok: true, status: 200, result: {} }; },
    async fetchJSON(path, init) {
      calls.push(`fetch:${init?.method ?? "GET"}:${path}`);
      fetches.push(`${init?.method ?? "GET"}:${path}`);
      if (path.startsWith("/api/v1/system/status")) return { ok: true, status: 200, result: { user: "tester" } };
      if (path.startsWith("/api/v1/fs/ls")) return { ok: true, status: 200, result: [] };
      if (path.startsWith("/api/v1/content/read")) return { ok: true, status: 200, result: "Profile fact" };
      if (path.startsWith("/api/v1/skills")) return { ok: true, status: 200, result: { skills: [] } };
      if (path.startsWith("/api/v1/search/search")) {
        return { ok: true, status: 200, result: { rendered: "Relevant memory fact", entries: [], stats: {} } };
      }
      if (path.startsWith("/api/v1/search/find")) return { ok: true, status: 200, result: { memories: [] } };
      if (path.startsWith("/api/v1/search/recall")) {
        return { ok: true, status: 200, result: { rendered: "Relevant memory fact", stats: {} } };
      }
      return { ok: false, status: 404, error: { code: "NOT_FOUND" } };
    },
  };
  return client;
}

function withPendingDir() {
  const root = mkdtempSync(join(tmpdir(), "myfish-scope-rw-"));
  const previousDir = process.env.OPENVIKING_PENDING_DIR;
  const previousDelay = process.env.OPENVIKING_DEFERRED_REPLAY_MS;
  process.env.OPENVIKING_PENDING_DIR = join(root, "pending");
  process.env.OPENVIKING_DEFERRED_REPLAY_MS = "600000";
  return {
    cleanup() {
      if (previousDir === undefined) delete process.env.OPENVIKING_PENDING_DIR;
      else process.env.OPENVIKING_PENDING_DIR = previousDir;
      if (previousDelay === undefined) delete process.env.OPENVIKING_DEFERRED_REPLAY_MS;
      else process.env.OPENVIKING_DEFERRED_REPLAY_MS = previousDelay;
      rmSync(root, { recursive: true, force: true });
    },
  };
}

function runtimeFor(client, resolveMemoryScope) {
  return new OpenVikingRuntime(client, { ...resolveConfig({}), commitTokenThreshold: 1000 }, silent, null, null, {
    resolveMemoryScope,
  });
}

test("read/capture flags default to true, survive normalization, and fail closed when invalid", () => {
  assert.deepEqual(normalizeMemoryScope(scoped()), {
    ...scoped(), allow_read: true, allow_capture: true,
  });
  assert.deepEqual(normalizeMemoryScope(scoped({ allow_read: false, allow_capture: true })), {
    ...scoped(), allow_read: false, allow_capture: true,
  });
  assert.deepEqual(normalizeMemoryScope(scoped({ allow_read: true, allow_capture: false })), {
    ...scoped(), allow_read: true, allow_capture: false,
  });
  assert.deepEqual(normalizeMemoryScope(scoped({ allow_read: false, allow_capture: false })), { kind: "none" });
  for (const value of [null, 0, "false", {}, []]) {
    assert.deepEqual(normalizeMemoryScope(scoped({ allow_read: value })), { kind: "none" });
    assert.deepEqual(normalizeMemoryScope(scoped({ allow_capture: value })), { kind: "none" });
  }
});

test("a subagent session is hard-blocked regardless of the authority scope", () => {
  const authority = () => scoped({ allow_read: true, allow_capture: true });
  assert.deepEqual(sessionMemoryScope({ id: "sub", header: { origin: "subagent", agentPreset: "standard" } }, authority), { kind: "none" });
  assert.deepEqual(sessionMemoryScope({ id: "worker", header: { agentPreset: "dsh-superagent-worker" } }, authority), { kind: "none" });
});

test("allow_read:false keeps the OV session writable but never issues a read request", async () => {
  const pending = withPendingDir();
  try {
    const client = recordingClient();
    const runtime = runtimeFor(client, () => scoped({ allow_read: false, allow_capture: true }));
    const agent = agentFor("sess-dialogue");

    assert.equal(await runtime.profileMessage(agent), null);
    assert.equal(await runtime.recallMessage(agent, userMessage()), null);
    assert.deepEqual(client.calls, []);

    runtime.capture(agent.session, userEvent());
    await runtime.flush(agent.session);
    assert.ok(client.calls.some(call => call.startsWith("message:")));
    assert.equal(client.calls.some(call => call.startsWith("fetch:")), false);

    runtime.maybeCommit(agent.session, { type: "turn/end" });
    await runtime.flush(agent.session);
    assert.ok(client.calls.some(call => call.startsWith("commit:")));
  } finally {
    pending.cleanup();
  }
});

test("allow_capture:false injects profile and recall but performs no capture or commit", async () => {
  const pending = withPendingDir();
  try {
    const client = recordingClient();
    const runtime = runtimeFor(client, () => scoped({ allow_read: true, allow_capture: false }));
    const agent = agentFor("sess-brain");

    const profile = await runtime.profileMessage(agent);
    const recall = await runtime.recallMessage(agent, userMessage());
    assert.ok(profile && JSON.stringify(profile).includes("Profile fact"));
    assert.ok(recall && JSON.stringify(recall).includes("Relevant memory fact"));
    assert.ok(client.fetches.some(call => call.includes("/api/v1/content/read")));
    assert.ok(client.fetches.some(call => call.includes("/api/v1/search/search")));

    runtime.capture(agent.session, userEvent());
    runtime.maybeCommit(agent.session, { type: "turn/end" });
    await runtime.flush(agent.session);
    assert.equal(client.calls.some(call => call.startsWith("message:")), false);
    assert.equal(client.calls.some(call => call.startsWith("commit:")), false);
  } finally {
    pending.cleanup();
  }
});

test("origin:subagent performs zero reads and zero writes even with a scoped authority", async () => {
  const pending = withPendingDir();
  try {
    const client = recordingClient();
    const runtime = runtimeFor(client, () => scoped({ allow_read: true, allow_capture: true }));
    const agent = agentFor("sess-subagent", { origin: "subagent", agentPreset: "standard" });

    assert.equal(await runtime.profileMessage(agent), null);
    assert.equal(await runtime.recallMessage(agent, userMessage()), null);
    runtime.capture(agent.session, userEvent());
    runtime.maybeCommit(agent.session, { type: "turn/end" });
    await runtime.flush(agent.session);
    assert.deepEqual(client.calls, []);
  } finally {
    pending.cleanup();
  }
});

test("a live downgrade to none closes reads and writes through refreshScope", async () => {
  const pending = withPendingDir();
  try {
    let current = scoped();
    const client = recordingClient();
    const runtime = runtimeFor(client, () => current);
    const agent = agentFor("sess-live");

    assert.ok(await runtime.profileMessage(agent));
    assert.ok(await runtime.recallMessage(agent, userMessage()));
    current = { kind: "none" };

    assert.equal(await runtime.profileMessage(agent), null);
    assert.equal(await runtime.recallMessage(agent, userMessage()), null);
    const writesBefore = client.calls.filter(call => call.startsWith("message:") || call.startsWith("commit:")).length;
    runtime.capture(agent.session, userEvent());
    runtime.maybeCommit(agent.session, { type: "turn/end" });
    await runtime.flush(agent.session);
    const writesAfter = client.calls.filter(call => call.startsWith("message:") || call.startsWith("commit:")).length;
    assert.equal(writesAfter, writesBefore);
  } finally {
    pending.cleanup();
  }
});