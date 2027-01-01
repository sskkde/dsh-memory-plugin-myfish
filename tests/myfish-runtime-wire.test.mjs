/**
 * R4 §4.3: composition-root wiring of the myfish broker.
 *
 * 覆盖：activation 解析（无 myFish 保持 upstream；有 myFish 缺 authority / 缺 stateDir 时 fail-closed 只放
 * health/status）、authority 驱动的 broker 允许/拒绝、deny 账本对 capture.write 的 wire 前拦截、sent receipt
 * 才能确认 assistant capture、包清单实际包含 src/myfish 模块。全部 ISOLATED/MOCK。
 */
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveMyFishActivation } from "../src/myfish/activation.mjs";
import { createMyFishBroker, createBrokerClient } from "../src/myfish/access-view.mjs";
import {
  canonicalCaptureKey,
  canonicalCapturePayload,
  captureEventId,
  captureEventType,
  classifyCapture,
  createCaptureDedup,
  isCanonicalCapture,
} from "../src/myfish/capture.mjs";

const authority = () => ({
  currentOwner: () => ({ ok: true, owner_id: "10001", policy_epoch: 1 }),
  audienceOf: () => "owner_private",
  sourceState: () => ({ denied: false, generation: 0, revision: null }),
  sentReceipt: (id) => id === "sent-1" ? { ok: true, intent_id: "sent-1", message_id: "m-1", channel: null, at: null } : { ok: false, code: "RECEIPT_NOT_SENT" },
  inboundCapture: () => null,
  inboundReceipt: () => null,
  sentCapture: () => null,
});


function innerRecording() {
  const calls = [];
  const bodies = [];
  const inner = {
    connected: true,
    config: {},
    async healthResult() { calls.push("health"); return { ok: true, status: 200 }; },
    async ensureSessionResult(id) { calls.push(`ensure:${id}`); return { ok: true, status: 200, result: {} }; },
    async getSession(id) { calls.push(`meta:${id}`); return { ok: true, result: {} }; },
    async addMessage(id) { calls.push(`message:${id}`); return { ok: true, status: 200, result: {} }; },
    async commitSession(id) { calls.push(`commit:${id}`); return { ok: true, status: 200, result: {} }; },
    async fetchJSON(path, init) { calls.push(`fetch:${init?.method ?? "GET"}:${path}`); bodies.push(String(init?.body ?? "")); return { ok: true, status: 200, result: {} }; },
  };
  return { inner, calls, bodies };
}

test("default non-strict runtime quietly degrades without an OV endpoint or enabled server", async () => {
  const { OpenVikingClient } = await import("../client.mjs");
  const { OpenVikingRuntime } = await import("../runtime.mjs");
  const { resolveConfig } = await import("../config.mjs");
  const dir = mkdtempSync(join(tmpdir(), "myfish-no-ov-"));
  const previousFetch = globalThis.fetch;
  const requests = [];
  const logs = [];
  let failureMode = "unreachable";
  globalThis.fetch = async (url) => {
    requests.push(String(url));
    if (failureMode === "unreachable") throw new Error("connection unavailable");
    return new Response(JSON.stringify({ status: "error" }), { status: 503 });
  };
  const env = {
    OPENVIKING_CREDENTIAL_SOURCE: "env",
    OPENVIKING_CONFIG_FILE: join(dir, "missing-ov.conf"),
    OPENVIKING_CLI_CONFIG_FILE: join(dir, "missing-ovcli.conf"),
  };
  const logger = Object.fromEntries(["debug", "info", "warn", "error"].map(level => [level, (...args) => logs.push([level, ...args])]));
  try {
    for (const [label, input, mode] of [["unconfigured", {}, "unreachable"], ["disabled", { endpoint: "http://ov.invalid" }, "disabled"]]) {
      failureMode = mode;
      const config = resolveConfig(input, env, dir);
      const client = new OpenVikingClient(config);
      const runtime = new OpenVikingRuntime(client, config, logger);
      const agent = { session: { id: `no-ov-${label}`, header: { cwd: dir } } };

      await assert.doesNotReject(runtime.initialize(agent));
      assert.equal(runtime.stateFor(agent.session).ready, false);
      assert.equal(await runtime.profileMessage(agent), null);
      assert.equal(await runtime.recallMessage(agent, [{ role: "user", content: "hello" }]), null);
      assert.equal(client.connected, false);
    }
    assert.ok(requests.length > 0);
    assert.ok(requests.every(url => url.endsWith("/health")));
    assert.deepEqual(logs, []);
  } finally {
    globalThis.fetch = previousFetch;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("activation is upstream-equivalent without input.myFish", () => {
  const resolved = resolveMyFishActivation({}, undefined);
  assert.equal(resolved.active, false);
  assert.equal(resolved.authority, null);
  assert.equal(resolved.ledger, null);
});

test("activation fails closed without a live authority or a durable state directory", () => {
  const missing = resolveMyFishActivation({ myFish: { stateDir: "/tmp/x" } }, { get: () => undefined });
  assert.equal(missing.reason, "AUTHORITY_MISSING");
  assert.deepEqual(missing.brokerAllowedOps, ["health", "status"]);
  const noDir = resolveMyFishActivation({ myFish: { authorityService: authority() } }, undefined);
  assert.equal(noDir.reason, "STATE_DIR_MISSING");
  const ok = resolveMyFishActivation({ myFish: { authorityService: authority(), stateDir: mkdtempSync(join(tmpdir(), "myfish-wire-")) } }, undefined);
  assert.equal(ok.reason, null);
  assert.equal(ok.brokerAllowedOps, null);
  assert.equal(typeof ok.ledger.persistDeny, "function");
});

test("the host-provided myFishMemoryAuthority service is discovered through ctx.get", () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-wire-"));
  const resolved = resolveMyFishActivation({ myFish: { stateDir: dir } }, { get: (name) => name === "myFishMemoryAuthority" ? authority() : undefined });
  assert.equal(resolved.reason, null);
  assert.equal(resolved.authority.currentOwner().owner_id, "10001");
  rmSync(dir, { recursive: true, force: true });
});

test("a late-arriving myFishMemoryAuthority expands the fail-closed gate without re-applying", () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-wire-"));
  let provided;
  const ctx = { get: (name) => name === "myFishMemoryAuthority" ? provided : undefined };
  const resolved = resolveMyFishActivation({ myFish: { stateDir: dir } }, ctx);
  // Apply-time: the SA has not registered the authority yet — fail-closed floor, not a permanent latch.
  assert.equal(resolved.reason, "AUTHORITY_MISSING");
  assert.equal(resolved.authorityReady, false);
  assert.deepEqual(resolved.brokerAllowedOps, ["health", "status"]);
  assert.equal(resolved.isReady(), false);
  // A broker built on the live gate (as index.mjs does) denies memory ops and admits only health/status.
  const broker = createMyFishBroker({ policy: { allowedOps: resolved.allowedOpsGate }, denyList: resolved.ledger });
  assert.equal(broker.openView({ op: "search", path: "/api/v1/search/q" }), null);
  assert.equal(broker.openView({ op: "capture.write", path: "/api/v1/sessions/s/messages" }), null);
  assert.equal(broker.openView({ op: "read", path: "/api/v1/content/read?uri=viking://x" }), null);
  assert.ok(broker.openView({ op: "health", path: "/health" }) !== null);
  assert.ok(broker.openView({ op: "status", path: "/api/v1/system/status" }) !== null);
  // The authority arrives later — no re-apply, no restart: the same broker now admits the full op set.
  provided = authority();
  assert.equal(resolved.resolveAuthority(), provided);
  assert.equal(resolved.isReady(), true);
  assert.ok(broker.openView({ op: "search", path: "/api/v1/search/q" }) !== null);
  assert.ok(broker.openView({ op: "capture.write", path: "/api/v1/sessions/s/messages" }) !== null);
  assert.ok(broker.openView({ op: "read", path: "/api/v1/content/read?uri=viking://x" }) !== null);
  // The lazy authority resolver feeds the capture closures too.
  assert.equal(resolved.resolveAuthority().currentOwner().owner_id, "10001");
  rmSync(dir, { recursive: true, force: true });
});

test("the ready gate never grants an op the host policy excluded", () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-wire-"));
  const resolved = resolveMyFishActivation({
    myFish: { authorityService: authority(), stateDir: dir, policy: { allowedOps: ["health", "status", "search"] } },
  }, undefined);
  assert.equal(resolved.isReady(), true);
  for (const op of ["health", "status", "search"]) assert.equal(resolved.allowedOpsGate.has(op), true);
  for (const op of ["capture.write", "commit", "read", "unknown"]) assert.equal(resolved.allowedOpsGate.has(op), false);
  rmSync(dir, { recursive: true, force: true });
});

test("the gate's ready-state op set matches the broker's built-in default allow list", () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-wire-"));
  const resolved = resolveMyFishActivation({ myFish: { authorityService: authority(), stateDir: dir } }, undefined);
  const viaDefault = createMyFishBroker({ policy: {} });
  for (const op of ["health", "session.ensure", "session.metadata", "status", "skills", "read", "list", "search", "capture.write", "commit"]) {
    assert.equal(resolved.allowedOpsGate.has(op), viaDefault.openView({ op, path: "/x" }) !== null, `op ${op}`);
  }
  assert.equal(resolved.allowedOpsGate.has("unknown"), false);
  rmSync(dir, { recursive: true, force: true });
});

test("the broker gates every entry through the authority-backed policy and the durable deny ledger", async () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-wire-"));
  const resolved = resolveMyFishActivation({ myFish: { authorityService: authority(), stateDir: dir } }, undefined);
  const denied = [];
  const broker = createMyFishBroker({
    policy: {},
    denyList: resolved.ledger,
    authorizeCapture: ({ event, payload }) => event !== undefined
      ? isCanonicalCapture(event, { isTrustedInbound: () => true, isConfirmedSent: () => false })
      : typeof payload === "object" && payload !== null,
    now: () => 1_700_000_000_000,
  });
  const { inner, calls } = innerRecording();
  const client = createBrokerClient(broker, inner);
  // A trusted inbound user event passes the canonical gate; an assistant final text without a sent receipt never does.
  const inbound = { type: "user/message", data: { role: "user", source: { kind: "user" }, content: "你好" } };
  assert.equal(broker.authorizeCapture({ event: inbound, payload: { role: "user" }, sessionId: "ov-1" }), true);
  const draft = { type: "assistant/message", data: { role: "assistant", content: "草稿" } };
  assert.equal(broker.authorizeCapture({ event: draft, payload: { role: "assistant" }, sessionId: "ov-1" }), false);
  // The runtime-gated payload still reaches the inner client once.
  const written = await client.addMessage("s1", { role: "user", parts: [{ type: "text", text: "你好" }] });
  assert.equal(written.ok, true);
  assert.equal(await client.fetchJSON("/api/v1/search/search", { method: "POST", body: JSON.stringify({ query: "test" }) }).then(r => r.ok), true);
  assert.deepEqual(calls, ["message:s1", "fetch:POST:/api/v1/search/search"]);
  // Durable deny first: after the tombstone, a payload citing the source is refused before any provider call.
  const persisted = resolved.ledger.persistDeny(["src-secret"], 2, "forget-wire-1");
  assert.equal(persisted.ok, true);
  const blocked = await client.addMessage("s1", { role: "user", parts: [{ type: "text", text: "src-secret 的内容" }] });
  assert.equal(blocked.ok, false);
  assert.ok(blocked.error.code === "MYFISH_RESTORE_DENIED" || blocked.error.code === "MYFISH_CAPTURE_NOT_CANONICAL");
  denied.push(blocked.error.code);
  // A fresh broker (restart) over the SAME durable ledger still refuses the denied source.
  const again = createMyFishBroker({ policy: {}, denyList: resolved.ledger, authorizeCapture: () => false });
  const { inner: inner2, calls: calls2 } = innerRecording();
  const client2 = createBrokerClient(again, inner2);
  const replay = await client2.fetchJSON("/api/v1/sessions/s1/messages", { method: "POST", body: JSON.stringify({ text: "src-secret" }) });
  assert.equal(replay.ok, false);
  assert.equal(replay.error.code, "MYFISH_RESTORE_DENIED");
  assert.deepEqual(calls2, []);
  rmSync(dir, { recursive: true, force: true });
});

test("the package manifest packs src/ so every imported myfish module ships", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.ok(pkg.files.includes("src/"), `files must include src/: ${JSON.stringify(pkg.files)}`);
  for (const file of ["access-view", "capture", "revocation", "activation"]) {
    assert.doesNotThrow(() => readFileSync(new URL(`../src/myfish/${file}.mjs`, import.meta.url), "utf8"));
  }
});


test("an admitted capture can be stored as its verbatim inbound text, never the router prompt", () => {
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    authorizeCapture: ({ event }) => event?.data?.id === "m-in",
    capturePayload: ({ event }) => event?.data?.id === "m-in" ? { role: "user", text: "真实原话", inbound_id: "inbound-1", audience: "owner_private" } : null,
  });
  const prompt = { role: "user", parts: [{ type: "text", text: "Reply naturally. Message from 10001: 真实原话" }] };
  const canonical = broker.capturePayload({ event: { data: { id: "m-in" } }, payload: prompt, sessionId: "ov-1" });
  assert.equal(canonical.text, "真实原话");
  assert.deepEqual(canonicalCapturePayload(prompt, canonical), { role: "user", parts: [{ type: "text", text: "真实原话" }] });
  // No canonical text: the caller keeps its payload instead of storing an empty or the wrapper text.
  assert.equal(canonicalCapturePayload(prompt, null), null);
  assert.equal(canonicalCapturePayload(prompt, { text: "" }), null);
  assert.equal(broker.capturePayload({ event: { data: { id: "m-other" } }, payload: prompt, sessionId: "ov-1" }), null);
  // Without an authority-supplied canonical mapping the broker keeps the captured payload untouched.
  const plain = createMyFishBroker({ policy: {}, denyList: null });
  assert.equal(plain.capturePayload({ event: { data: { id: "m-in" } }, payload: prompt, sessionId: "ov-1" }), null);
});


test("assistant messages are classified sent / pending / denied, and their id is read from data.message", () => {
  const event = { type: "assistant/message", data: { message: { id: "m-a", role: "assistant", content: [{ type: "text", text: "x" }] } } };
  assert.equal(captureEventId(event), "m-a");
  assert.equal(captureEventId({ type: "user/message", data: { id: "u-a" } }), "u-a");
  const sent = classifyCapture(event, { sentDecision: () => "sent" });
  assert.equal(sent, "sent");
  assert.equal(classifyCapture(event, { sentDecision: () => "pending" }), "pending");
  assert.equal(classifyCapture(event, { sentDecision: () => "denied" }), "denied");
  assert.equal(classifyCapture(event, { sentDecision: (_event, context) => context.sessionId === "s1" ? "pending" : "denied" }, { sessionId: "s1" }), "pending");
  const user = { type: "user/message", data: { id: "u-a", role: "user", source: { kind: "user" } } };
  assert.equal(classifyCapture(user, { isTrustedInbound: () => true }), "inbound");
  assert.equal(classifyCapture(user, { isTrustedInbound: () => false }), "denied");
});

test("the replay gate re-checks the authority, strips provenance and never writes while pending", async () => {
  const { inner, calls, bodies } = innerRecording();
  let state = "pending";
  const broker = createMyFishBroker({
    policy: {},
    denyList: null,
    captureReplay: ({ payload }) => payload?.myfish_capture?.message_id === "m-a" ? state : "deny",
  });
  const client = createBrokerClient(broker, inner);
  const body = JSON.stringify({ role: "assistant", parts: [{ type: "text", text: "最终回复" }], myfish_capture: { message_id: "m-a" } });
  const pending = await client.fetchJSON("/api/v1/sessions/s1/messages", { method: "POST", body });
  assert.equal(pending.ok, false);
  assert.equal(pending.error.code, "MYFISH_CAPTURE_PENDING");
  assert.deepEqual(calls, []);
  state = "allow";
  const allowed = await client.fetchJSON("/api/v1/sessions/s1/messages", { method: "POST", body });
  assert.equal(allowed.ok, true);
  assert.deepEqual(calls, ["fetch:POST:/api/v1/sessions/s1/messages"]);
  // The inner client never sees the internal provenance field.
  assert.equal(JSON.parse(bodies.at(-1)).myfish_capture, undefined);
  assert.equal(JSON.parse(bodies.at(-1)).parts[0].text, "最终回复");
  state = "deny";
  const denied = await client.fetchJSON("/api/v1/sessions/s1/messages", { method: "POST", body });
  assert.equal(denied.ok, false);
  assert.equal(denied.error.code, "MYFISH_CAPTURE_NOT_CANONICAL");
});

test("a deferred assistant capture waits in the pending queue and is written only after the receipt is sent", async () => {
  const { mkdtempSync, readdirSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { OpenVikingRuntime } = await import("../runtime.mjs");
  const { resolveConfig } = await import("../config.mjs");
  const dir = mkdtempSync(join(tmpdir(), "myfish-defer-"));
  const previousDir = process.env.OPENVIKING_PENDING_DIR;
  const previousDelay = process.env.OPENVIKING_DEFERRED_REPLAY_MS;
  process.env.OPENVIKING_PENDING_DIR = join(dir, "pending");
  process.env.OPENVIKING_DEFERRED_REPLAY_MS = "10";
  try {
    let sent = false;
    const broker = createMyFishBroker({
      policy: {},
      denyList: null,
      authorizeCapture: () => "defer",
      captureReplay: ({ payload }) => payload?.myfish_capture?.message_id === "msg-a" ? (sent ? "allow" : "pending") : "deny",
    });
    const { inner, calls, bodies } = innerRecording();
    const client = createBrokerClient(broker, inner);
    // With myfish active every live Session carries a trusted scope; an unregistered one is disabled.
    // This fixture exercises the capture queue, so it registers the owner-private scope the SA would hand over.
    const hooks = { resolveMemoryScope: () => ({ kind: "scoped", allow_self: true, peer_ids: [] }) };
    const runtime = new OpenVikingRuntime(client, resolveConfig({}), { debug: () => {}, warn: () => {}, error: () => {} }, () => ({ peerId: "peer-1" }), broker, hooks);
    runtime.capture({ id: "sess-defer" }, {
      type: "assistant/message",
      data: { message: { id: "msg-a", role: "assistant", content: [{ type: "text", text: "最终回复" }], source: { kind: "model" } } },
    });
    const files = () => { try { return readdirSync(process.env.OPENVIKING_PENDING_DIR).filter(name => name.endsWith(".json")); } catch { return []; } };
    for (let i = 0; i < 100 && files().length === 0; i++) await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(files().length, 1);
    // The scheduled replay ran while the receipt was still pending: the item stayed queued, nothing reached the wire.
    await new Promise(resolve => setTimeout(resolve, 80));
    assert.deepEqual(calls.filter(call => call.startsWith("fetch:POST")), []);
    assert.equal(files().length, 1);
    sent = true;
    await runtime.replayPendingQueue({ consumeRetries: false });
    const writes = calls.filter(call => /^fetch:POST:\/api\/v1\/sessions\/.*\/messages$/u.test(call));
    assert.equal(writes.length, 1);
    assert.equal(files().length, 0);
    assert.equal(JSON.parse(bodies.at(-1)).myfish_capture, undefined);
    await runtime.disposeAll();
  } finally {
    if (previousDir === undefined) delete process.env.OPENVIKING_PENDING_DIR; else process.env.OPENVIKING_PENDING_DIR = previousDir;
    if (previousDelay === undefined) delete process.env.OPENVIKING_DEFERRED_REPLAY_MS; else process.env.OPENVIKING_DEFERRED_REPLAY_MS = previousDelay;
    rmSync(dir, { recursive: true, force: true });
  }
});

async function waitUntil(check, timeoutMs = 4000, intervalMs = 10) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await check()) return;
    await new Promise(resolve => setTimeout(resolve, intervalMs));
  }
  throw new Error("TIMEOUT");
}

function capabilityInner(result) {
  const calls = [];
  const bodies = [];
  const inner = {
    connected: true,
    config: {},
    async addMessage(sessionId, payload) {
      calls.push(`message:${sessionId}`);
      bodies.push(payload);
      return { ok: true, status: 200, result: { ...result } };
    },
    async fetchJSON(path, init) {
      calls.push(`fetch:${init?.method ?? "GET"}:${path}`);
      bodies.push(String(init?.body ?? ""));
      return { ok: true, status: 200, result: { ...result } };
    },
  };
  return { inner, calls, bodies };
}

test("delivery_metadata writes require an explicit capability ack and log capability_mismatch without blocking text", async () => {
  const payload = {
    role: "user",
    parts: [{ type: "text", text: "看这个文件" }],
    delivery_metadata: { non_text_part_kinds: ["image", "file"] },
  };
  // Old OV server: the write succeeds but never acknowledges the capability → structured diagnostic, text stored.
  const oldLogs = [];
  const oldBroker = createMyFishBroker({
    policy: {},
    denyList: null,
    authorizeCapture: () => true,
    log: (stage, data) => oldLogs.push({ stage, data }),
  });
  const old = capabilityInner({});
  const oldClient = createBrokerClient(oldBroker, old.inner);
  const written = await oldClient.addMessage("sess-old", payload);
  assert.equal(written.ok, true);
  assert.deepEqual(old.calls, ["message:sess-old"]);
  assert.equal(old.bodies[0].delivery_metadata.non_text_part_kinds.join(","), "image,file");
  assert.equal(oldLogs.length, 1);
  assert.equal(oldLogs[0].stage, "capability_mismatch");
  assert.equal(oldLogs[0].data.capability, "delivery_metadata");
  assert.equal(oldLogs[0].data.sessionId, "sess-old");
  assert.equal(JSON.stringify(oldLogs[0]).includes("secret"), false);
  // A plain text write (no delivery metadata) never triggers the diagnostic.
  assert.equal((await oldClient.addMessage("sess-plain", { role: "user", parts: [{ type: "text", text: "普通" }] })).ok, true);
  assert.equal(oldLogs.length, 1);

  // Upgraded server: either acknowledgement flag confirms support → no mismatch.
  for (const result of [{ delivery_metadata_saved: true }, { delivery_metadata_supported: true }]) {
    const logs = [];
    const broker = createMyFishBroker({
      policy: {},
      denyList: null,
      authorizeCapture: () => true,
      log: (stage, data) => logs.push({ stage, data }),
    });
    const upgraded = capabilityInner(result);
    const response = await createBrokerClient(broker, upgraded.inner).addMessage("sess-new", payload);
    assert.equal(response.ok, true);
    assert.deepEqual(upgraded.calls, ["message:sess-new"]);
    assert.equal(logs.length, 0);
  }

  // Replay path: the same check runs after a deferred capture write and still forwards delivery metadata.
  const replayLogs = [];
  const replayBroker = createMyFishBroker({
    policy: {},
    denyList: null,
    captureReplay: () => ({ decision: "allow", text: "看这个文件" }),
    log: (stage, data) => replayLogs.push({ stage, data }),
  });
  const replay = capabilityInner({});
  const replayClient = createBrokerClient(replayBroker, replay.inner);
  const body = JSON.stringify({
    role: "assistant",
    parts: [{ type: "text", text: "看这个文件" }],
    delivery_metadata: { non_text_part_kinds: ["image"] },
    myfish_capture: { message_id: "msg-meta", dsh_session_id: "dsh-1" },
  });
  const replayed = await replayClient.fetchJSON(
    "/api/v1/sessions/ov-meta/messages",
    { method: "POST", body },
    { actorPeerId: "", ovSessionId: "ov-meta" },
  );
  assert.equal(replayed.ok, true);
  assert.deepEqual(replay.calls, ["fetch:POST:/api/v1/sessions/ov-meta/messages"]);
  assert.equal(JSON.parse(replay.bodies[0]).delivery_metadata.non_text_part_kinds[0], "image");
  assert.equal(JSON.parse(replay.bodies[0]).myfish_capture, undefined);
  assert.equal(replayLogs.length, 1);
  assert.equal(replayLogs[0].stage, "capability_mismatch");
  assert.equal(replayLogs[0].data.sessionId, "ov-meta");
});

test("defer → replay → same event re-arrival writes once; the persisted dedup survives a restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "myfish-canonical-dedup-"));
  const previousDir = process.env.OPENVIKING_PENDING_DIR;
  const previousDelay = process.env.OPENVIKING_DEFERRED_REPLAY_MS;
  process.env.OPENVIKING_PENDING_DIR = join(dir, "pending");
  process.env.OPENVIKING_DEFERRED_REPLAY_MS = "600000";
  const dedupPath = join(dir, "state", "myfish-capture-dedup.json");
  const scope = { kind: "scoped", allow_self: true, peer_ids: [] };
  let sent = false;
  const makeBroker = dedup => createMyFishBroker({
    policy: {},
    denyList: null,
    authorizeCapture: (query) => {
      if (query?.event === undefined) return true;
      if (query.event?.type !== "assistant/message") return false;
      if (!sent) return "defer";
      const key = canonicalCaptureKey({
        sessionId: query.sessionId,
        eventType: captureEventType(query.event),
        messageId: captureEventId(query.event),
      });
      return key !== null && !dedup.seen(key);
    },
    captureReplay: ({ payload, sessionId }) => {
      const messageId = payload?.myfish_capture?.message_id;
      const key = canonicalCaptureKey({
        sessionId,
        eventType: "assistant/message",
        messageId: typeof messageId === "string" ? messageId : "",
      });
      if (key === null) return "deny";
      if (!sent) return "pending";
      dedup.seen(key);
      return "allow";
    },
  });
  const event = {
    type: "assistant/message",
    data: { message: { id: "msg-canonical", role: "assistant", content: [{ type: "text", text: "最终回复" }], source: { kind: "model" } } },
  };
  const pendingFiles = () => {
    try { return readdirSync(process.env.OPENVIKING_PENDING_DIR).filter(name => name.endsWith(".json")); } catch { return []; }
  };
  const messagePosts = calls => calls.filter(call => (
    /^fetch:POST:\/api\/v1\/sessions\/.*\/messages$/u.test(call) || call.startsWith("message:")
  ));
  const quiet = { debug() {}, warn() {}, error() {} };
  try {
    const { OpenVikingRuntime } = await import("../runtime.mjs");
    const { resolveConfig } = await import("../config.mjs");
    const dedup = createCaptureDedup({ persistPath: dedupPath });
    const broker = makeBroker(dedup);
    const { inner, calls } = innerRecording();
    const runtime = new OpenVikingRuntime(
      createBrokerClient(broker, inner),
      resolveConfig({}),
      quiet,
      () => ({ peerId: "peer-1" }),
      broker,
      { resolveMemoryScope: () => scope },
    );
    runtime.capture({ id: "sess-canonical" }, event);
    await waitUntil(() => pendingFiles().length === 1);
    assert.equal(messagePosts(calls).length, 0, "a deferred capture does not write yet");
    sent = true;
    const summary = await runtime.replayPendingQueue({ consumeRetries: false });
    assert.equal(summary.replayed, 1);
    assert.equal(messagePosts(calls).length, 1, "the replay writes exactly once");
    assert.equal(pendingFiles().length, 0);
    // The same assistant event arrives again after the replay: the canonical key is already seen.
    runtime.capture({ id: "sess-canonical" }, event);
    await runtime.flush({ id: "sess-canonical" });
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(messagePosts(calls).length, 1);
    await runtime.disposeAll();

    // A restarted process reloads the persisted dedup: the same event still does not write again.
    const restartedDedup = createCaptureDedup({ persistPath: dedupPath });
    const restartedBroker = makeBroker(restartedDedup);
    const restarted = innerRecording();
    const restartedRuntime = new OpenVikingRuntime(
      createBrokerClient(restartedBroker, restarted.inner),
      resolveConfig({}),
      quiet,
      () => ({ peerId: "peer-1" }),
      restartedBroker,
      { resolveMemoryScope: () => scope },
    );
    restartedRuntime.capture({ id: "sess-canonical" }, event);
    await restartedRuntime.flush({ id: "sess-canonical" });
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(messagePosts(restarted.calls).length, 0);
    await restartedRuntime.disposeAll();
  } finally {
    if (previousDir === undefined) delete process.env.OPENVIKING_PENDING_DIR; else process.env.OPENVIKING_PENDING_DIR = previousDir;
    if (previousDelay === undefined) delete process.env.OPENVIKING_DEFERRED_REPLAY_MS; else process.env.OPENVIKING_DEFERRED_REPLAY_MS = previousDelay;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("apply wires the canonical dedup, stable replay identity and persisted dedup across a restart (skipped without host deps)", async t => {
  let plugin;
  try {
    plugin = await import("../index.mjs");
  } catch (error) {
    t.skip(`index.mjs host deps unavailable: ${error?.message ?? error}`);
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "myfish-apply-dedup-"));
  const previousDir = process.env.OPENVIKING_PENDING_DIR;
  const previousDelay = process.env.OPENVIKING_DEFERRED_REPLAY_MS;
  process.env.OPENVIKING_PENDING_DIR = join(dir, "pending");
  process.env.OPENVIKING_DEFERRED_REPLAY_MS = "600000";
  const previousFetch = globalThis.fetch;
  const requests = [];
  globalThis.fetch = async (url, init = {}) => {
    requests.push({
      url: String(url),
      method: init.method ?? "GET",
      body: typeof init.body === "string" ? init.body : null,
    });
    return new Response(JSON.stringify({ status: "ok", result: {} }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  let sent = false;
  const scope = { kind: "scoped", allow_self: true, peer_ids: [] };
  const authority = {
    currentOwner: () => ({ ok: true, owner_id: "owner-1", policy_epoch: 1 }),
    audienceOf: () => "owner_private",
    sourceState: () => ({ denied: false, generation: 0, revision: null }),
    sentReceipt: () => ({ ok: false, code: "RECEIPT_NOT_SENT" }),
    memoryScopeOfSession: () => scope,
    capturePayload: () => null,
    canonicalSent: (event) => {
      const id = event?.data?.message?.id ?? event?.data?.id;
      if (id !== "msg-apply-dedup") return { ok: false, code: "SENT_UNBOUND" };
      return sent ? { ok: true, intent_id: "intent-1", text: "最终回复" } : { ok: false, code: "RECEIPT_NOT_SENT" };
    },
  };
  const boot = () => {
    const provided = new Map();
    const effects = [];
    const ctx = {
      logger: { info() {}, warn() {}, debug() {}, error() {} },
      get: name => provided.get(name),
      provide: (name, value) => provided.set(name, value),
      effect: callback => effects.push(callback),
      on() {},
      plugin() {},
    };
    plugin.apply(ctx, {
      endpoint: "http://ov.invalid",
      apiKey: "test-key",
      account: "default",
      user: "owner",
      authMode: "trusted",
      myFish: { stateDir: join(dir, "state"), now: () => 1_000, authorityService: authority },
    });
    const runtime = provided.get("openvikingMemory");
    return {
      runtime,
      async cleanup() {
        runtime?.stopDrainer();
        for (const callback of effects.reverse()) {
          try {
            const dispose = callback();
            if (typeof dispose === "function") await dispose();
          } catch { /* test cleanup */ }
        }
      },
    };
  };
  const pendingFiles = () => {
    try { return readdirSync(process.env.OPENVIKING_PENDING_DIR).filter(name => name.endsWith(".json")); } catch { return []; }
  };
  const messagePosts = () => requests.filter(request => (
    request.method === "POST" && /\/api\/v1\/sessions\/[^/]+\/messages$/u.test(request.url)
  ));
  const event = {
    type: "assistant/message",
    data: { message: { id: "msg-apply-dedup", role: "assistant", content: [{ type: "text", text: "最终回复" }], source: { kind: "model" } } },
  };
  const session = { id: "sess-apply-dedup" };
  try {
    const first = boot();
    assert.ok(first.runtime, "apply must provide the runtime");
    first.runtime.capture(session, event);
    await waitUntil(() => pendingFiles().length === 1);
    assert.equal(messagePosts().length, 0, "the pending receipt defers the capture");
    sent = true;
    const summary = await first.runtime.replayPendingQueue({ consumeRetries: false });
    assert.equal(summary.replayed, 1);
    assert.equal(messagePosts().length, 1, "the deferred replay writes exactly once");
    assert.equal(pendingFiles().length, 0);
    // Same event arrives again in the same process: the canonical key is already seen.
    first.runtime.capture(session, event);
    await first.runtime.flush(session);
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(messagePosts().length, 1);
    await first.cleanup();

    // Restart: a fresh apply reloads the persisted dedup from the state directory next to the pending queue.
    const second = boot();
    assert.ok(second.runtime, "apply must provide the runtime after restart");
    second.runtime.capture(session, event);
    await second.runtime.flush(session);
    await new Promise(resolve => setTimeout(resolve, 30));
    assert.equal(messagePosts().length, 1, "a restarted process does not re-capture the same event");
    await second.cleanup();
  } finally {
    globalThis.fetch = previousFetch;
    if (previousDir === undefined) delete process.env.OPENVIKING_PENDING_DIR; else process.env.OPENVIKING_PENDING_DIR = previousDir;
    if (previousDelay === undefined) delete process.env.OPENVIKING_DEFERRED_REPLAY_MS; else process.env.OPENVIKING_DEFERRED_REPLAY_MS = previousDelay;
    rmSync(dir, { recursive: true, force: true });
  }
});
