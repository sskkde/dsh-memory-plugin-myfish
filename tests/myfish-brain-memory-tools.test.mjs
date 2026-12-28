/**
 * T02 (docs #60): controlled OpenViking memory tools.
 *
 * Covers the `write` permit family, single-leaf `fs.delete` guardrails, the
 * group-audience read isolation, the owner-private `rememberFact` independent
 * Session commit, the broker MCP default-off invariant, and fail-closed
 * regressions for every controlled entry point.
 *
 * Everything here is isolated: an inner client fake, an authority stub and an
 * in-memory permit manager. No network, no real credential.
 */
import test from "node:test";
import assert from "node:assert/strict";

import {
  createMyFishBroker,
  createBrokerClient,
  isMemoryUriInRoots,
  memoryRootsForScope,
  operationOfCall,
} from "../src/myfish/access-view.mjs";
import { createAuthorityPermits, permitFamilyFor } from "../src/myfish/permit.mjs";
import { OpenVikingRuntime } from "../runtime.mjs";

const silent = { debug() {}, info() {}, warn() {}, error() {} };
const OWNER_CONFIG = Object.freeze({ user: "owner", peerId: "", enabled: true });
const OWNER_SCOPE = Object.freeze({ kind: "scoped", allow_self: true, peer_ids: Object.freeze([]) });
const GROUP_SCOPE = Object.freeze({
  kind: "scoped",
  allow_self: false,
  peer_ids: Object.freeze(["qq-group-20001"]),
});
const MIXED_SCOPE = Object.freeze({
  kind: "scoped",
  allow_self: true,
  peer_ids: Object.freeze(["qq-group-20001"]),
});
const SELF_ROOT = "viking://user/owner/memories";
const GROUP_ROOT = "viking://user/owner/peers/qq-group-20001/memories";
const ALLOWED_OPS = [
  "health", "session.ensure", "session.metadata", "status", "skills",
  "read", "list", "search", "capture.write", "commit", "fs.delete", "authority",
];

/** Records every provider call and answers with neutral, synthetic payloads. */
function recordingInner({ handler = null, health = { ok: true, status: 200 } } = {}) {
  const calls = [];
  const inner = {
    connected: true,
    config: {},
    calls,
    async healthResult() {
      calls.push({ kind: "health" });
      return health;
    },
    async ensureSessionResult(sessionId, peerId, memoryPolicy) {
      calls.push({ kind: "ensure", sessionId, peerId, memoryPolicy });
      return { ok: true, status: 200, result: {} };
    },
    async addMessage(sessionId, payload, peerId) {
      calls.push({ kind: "add", sessionId, payload, peerId });
      return { ok: true, status: 200, result: {} };
    },
    async commitSession(sessionId, peerId, options) {
      calls.push({ kind: "commit", sessionId, peerId, options });
      return { ok: true, status: 200, result: {} };
    },
    async fetchJSON(path, init = {}, options = {}) {
      let bodyParsed = null;
      if (typeof init.body === "string") {
        try { bodyParsed = JSON.parse(init.body); } catch { bodyParsed = null; }
      }
      calls.push({
        kind: "fetch",
        path,
        method: init.method ?? "GET",
        headers: { ...(init.headers ?? {}) },
        body: typeof init.body === "string" ? init.body : null,
        bodyParsed,
        options,
      });
      if (typeof handler === "function") {
        const override = handler({ path, init, options, bodyParsed });
        if (override !== undefined) return override;
      }
      if (path === "/api/v1/myfish/authority/admit") {
        return { ok: true, status: 200, result: { admission: { permit_id: "p-test" } } };
      }
      return { ok: true, status: 200, result: {} };
    },
  };
  return { inner, calls };
}

function authorityTuple(scope) {
  const normalized = scope ?? OWNER_SCOPE;
  return {
    subject: "owner",
    allow_self: normalized.allow_self === true,
    peer_ids: Array.isArray(normalized.peer_ids) ? [...normalized.peer_ids] : [],
    sources: [{ source_id: "inbound:test:1", generation: 1 }],
    policy_epoch: 0,
  };
}

function makeAuthority(scopeOf) {
  const seen = [];
  return {
    seen,
    maintenanceScopeInputs(sessionId) {
      seen.push(sessionId);
      return authorityTuple(typeof scopeOf === "function" ? scopeOf(sessionId) : scopeOf);
    },
  };
}

function composeRuntime({
  scopes = {},
  defaultScope = null,
  health = { ok: true, status: 200 },
  handler = null,
  permitsEnabled = true,
} = {}) {
  const scopeOf = sessionId => scopes[sessionId] ?? defaultScope;
  const authority = makeAuthority(scopeOf);
  const permits = permitsEnabled
    ? createAuthorityPermits({ authority, verifiedSubject: () => "owner", now: () => 1_000 })
    : null;
  const broker = createMyFishBroker({ policy: { allowedOps: ALLOWED_OPS }, permits });
  const { inner, calls } = recordingInner({ handler, health });
  const client = createBrokerClient(broker, inner);
  if (permits !== null) permits.attachBrokerClient(() => client);
  const runtime = new OpenVikingRuntime(client, OWNER_CONFIG, silent, null, broker, {
    resolveMemoryScope: scopeOf,
  });
  return { authority, permits, broker, inner, client, calls, runtime };
}

test("fs.delete maps to the write permit family and admits only the write purpose", async () => {
  assert.equal(permitFamilyFor("fs.delete", "DELETE", "/api/v1/fs?uri=x&recursive=false"), "write");
  assert.equal(permitFamilyFor("fs.delete", "DELETE", "/api/v1/fs"), "write");
  assert.equal(permitFamilyFor("fs.delete", "DELETE", "/api/v1/content/read?uri=x"), null);
  assert.equal(permitFamilyFor("read", "GET", "/api/v1/content/read?uri=x"), "read");
  assert.equal(permitFamilyFor("commit", "POST", "/api/v1/sessions/s/commit"), "commit");

  const authority = makeAuthority(() => OWNER_SCOPE);
  const admissions = [];
  const permits = createAuthorityPermits({
    authority,
    verifiedSubject: () => "owner",
    now: () => 1_000,
  });
  permits.attachBrokerClient(() => ({
    async fetchJSON(path, init = {}) {
      const body = typeof init.body === "string" ? JSON.parse(init.body) : null;
      admissions.push({ path, body });
      return {
        ok: true,
        status: 200,
        result: { admission: { permit_id: `p-${body?.purposes?.join("-")}` } },
      };
    },
  }));
  assert.equal(await permits.permitFor("dsh-owner", "write"), "p-write");
  assert.equal(await permits.permitFor("dsh-owner", "read"), "p-read");
  assert.equal(admissions[0].path, "/api/v1/myfish/authority/admit");
  assert.deepEqual(admissions[0].body.purposes, ["write"]);
  assert.deepEqual(admissions[1].body.purposes, ["read"]);
  assert.deepEqual(authority.seen, ["dsh-owner", "dsh-owner", "dsh-owner", "dsh-owner"]);
});

test("operationOfCall identifies only DELETE /api/v1/fs as fs.delete", () => {
  assert.equal(
    operationOfCall(
      "fetch",
      "/api/v1/fs?uri=viking://user/owner/memories/profile.md&recursive=false",
      "DELETE",
    ),
    "fs.delete",
  );
  assert.equal(operationOfCall("fetch", "/api/v1/fs", "DELETE"), "fs.delete");
  assert.equal(operationOfCall("fetch", "/api/v1/fs?uri=x", "GET"), "unknown");
  assert.equal(operationOfCall("fetch", "/api/v1/fs?uri=x", "POST"), "unknown");
  assert.equal(operationOfCall("fetch", "/api/v1/fs/ls?uri=x", "GET"), "list");
  assert.equal(operationOfCall("fetch", "/api/v1/fs/delete?uri=x", "DELETE"), "unknown");
});

test("audience roots keep group and self memory subtrees apart", () => {
  assert.deepEqual(memoryRootsForScope("owner", OWNER_SCOPE), [SELF_ROOT]);
  assert.deepEqual(memoryRootsForScope("owner", GROUP_SCOPE), [GROUP_ROOT]);
  assert.deepEqual(memoryRootsForScope("owner", MIXED_SCOPE), [
    SELF_ROOT,
    "viking://user/owner/peers/qq-group-20001/memories",
  ]);
  assert.deepEqual(memoryRootsForScope("../escape", OWNER_SCOPE), []);
  assert.deepEqual(memoryRootsForScope("owner", { allow_self: true, peer_ids: ["../escape"] }), [SELF_ROOT]);
  assert.equal(isMemoryUriInRoots(`${SELF_ROOT}/profile.md`, [SELF_ROOT], { leafFile: true }), true);
  assert.equal(isMemoryUriInRoots(`${SELF_ROOT}/preferences/drink.md`, [SELF_ROOT], { leafFile: true }), true);
  assert.equal(isMemoryUriInRoots(SELF_ROOT, [SELF_ROOT], { leafFile: true }), false);
  assert.equal(isMemoryUriInRoots(`${SELF_ROOT}/`, [SELF_ROOT], { leafFile: true }), false);
  assert.equal(isMemoryUriInRoots(`${SELF_ROOT}/preferences`, [SELF_ROOT], { leafFile: true }), false);
  assert.equal(isMemoryUriInRoots(`${SELF_ROOT}/../other.md`, [SELF_ROOT], { leafFile: true }), false);
  assert.equal(isMemoryUriInRoots(`${SELF_ROOT}/sub/note.md`, [GROUP_ROOT], { allowRoot: true }), false);
  assert.equal(isMemoryUriInRoots(GROUP_ROOT, [GROUP_ROOT], { allowRoot: true }), true);
  assert.equal(isMemoryUriInRoots(GROUP_ROOT, [GROUP_ROOT], { leafFile: true }), false);
  assert.equal(isMemoryUriInRoots("viking://~/memories/profile.md", [SELF_ROOT], { leafFile: true }), false);
});

test("the broker default admits only single-leaf non-recursive fs.delete inside memories roots", () => {
  const broker = createMyFishBroker({ policy: {} });
  assert.equal(broker.allowsMcp(), false, "MCP mounting stays fail-closed by default");
  const roots = [SELF_ROOT];
  const deletePath = uri => `/api/v1/fs?uri=${encodeURIComponent(uri)}&recursive=false`;
  const allowed = broker.openView({
    op: "fs.delete",
    path: deletePath(`${SELF_ROOT}/preferences/drink.md`),
    memoryRoots: roots,
  });
  assert.notEqual(allowed, null);

  const refusals = [
    ["recursive true", `/api/v1/fs?uri=${encodeURIComponent(`${SELF_ROOT}/profile.md`)}&recursive=true`, roots],
    ["recursive omitted", `/api/v1/fs?uri=${encodeURIComponent(`${SELF_ROOT}/profile.md`)}`, roots],
    ["self root", deletePath(SELF_ROOT), roots],
    ["trailing slash", deletePath(`${SELF_ROOT}/`), roots],
    ["memory directory", deletePath(`${SELF_ROOT}/preferences`), roots],
    ["dot-dot traversal", deletePath(`${SELF_ROOT}/../other.md`), roots],
    ["other subject", deletePath("viking://user/other/memories/profile.md"), roots],
    ["group self leak", deletePath(`${SELF_ROOT}/profile.md`), [GROUP_ROOT]],
    ["wildcard", deletePath(`${SELF_ROOT}/*.md`), roots],
    ["no roots", deletePath(`${SELF_ROOT}/profile.md`), null],
    ["wrong path", `/api/v1/fs/ls?uri=${encodeURIComponent(`${SELF_ROOT}/profile.md`)}&recursive=false`, roots],
  ];
  for (const [label, path, memoryRoots] of refusals) {
    assert.equal(broker.openView({ op: "fs.delete", path, memoryRoots }), null, label);
  }
  assert.notEqual(broker.openView({
    op: "fs.delete",
    path: deletePath(`${GROUP_ROOT}/notes.md`),
    memoryRoots: [GROUP_ROOT],
  }), null);
  assert.ok(broker.meters()["fs.delete"].denied > 0);
});

test("broker client exposes controlled search/read/delete and refuses out-of-scope calls", async () => {
  const broker = createMyFishBroker({ policy: { allowedOps: ALLOWED_OPS }, permits: null });
  const { inner, calls } = recordingInner();
  const client = createBrokerClient(broker, inner);
  assert.equal(typeof client.searchMemories, "function");
  assert.equal(typeof client.readMemory, "function");
  assert.equal(typeof client.deleteMemoryFile, "function");

  const searched = await client.searchMemories({
    query: "drink",
    targetUri: SELF_ROOT,
    limit: 3,
    memoryRoots: [SELF_ROOT],
  });
  assert.equal(searched.ok, true);
  const searchCall = calls.find(call => call.kind === "fetch" && call.path === "/api/v1/search/find");
  assert.ok(searchCall);
  assert.deepEqual(searchCall.bodyParsed, {
    query: "drink",
    target_uri: SELF_ROOT,
    limit: 3,
    score_threshold: 0,
  });
  assert.equal("memoryRoots" in searchCall.options, false);

  const read = await client.readMemory({ uri: `${SELF_ROOT}/profile.md`, memoryRoots: [SELF_ROOT] });
  assert.equal(read.ok, true);
  const readCall = calls.find(call => call.kind === "fetch" && call.path.startsWith("/api/v1/content/read"));
  assert.ok(readCall);
  assert.equal(readCall.path, `/api/v1/content/read?uri=${encodeURIComponent(`${SELF_ROOT}/profile.md`)}`);
  assert.equal("memoryRoots" in readCall.options, false);

  const deleted = await client.deleteMemoryFile({ uri: `${SELF_ROOT}/profile.md`, memoryRoots: [SELF_ROOT] });
  assert.equal(deleted.ok, true);
  const deleteCall = calls.find(call => call.kind === "fetch" && call.method === "DELETE");
  assert.ok(deleteCall);
  assert.equal(
    deleteCall.path,
    `/api/v1/fs?uri=${encodeURIComponent(`${SELF_ROOT}/profile.md`)}&recursive=false`,
  );

  const before = calls.length;
  const outside = await client.readMemory({ uri: `${GROUP_ROOT}/notes.md`, memoryRoots: [SELF_ROOT] });
  assert.equal(outside.ok, false);
  assert.equal(outside.error.code, "MYFISH_VIEW_DENIED");
  const directoryDelete = await client.deleteMemoryFile({
    uri: `${SELF_ROOT}/preferences`,
    memoryRoots: [SELF_ROOT],
  });
  assert.equal(directoryDelete.ok, false);
  assert.equal(directoryDelete.error.code, "MYFISH_VIEW_DENIED");
  const traversalDelete = await client.deleteMemoryFile({
    uri: `${SELF_ROOT}/../other.md`,
    memoryRoots: [SELF_ROOT],
  });
  assert.equal(traversalDelete.ok, false);
  assert.equal(traversalDelete.error.code, "MYFISH_VIEW_DENIED");
  const badSearch = await client.searchMemories({
    query: "x",
    targetUri: GROUP_ROOT,
    memoryRoots: [SELF_ROOT],
  });
  assert.equal(badSearch.ok, false);
  assert.equal(badSearch.error.code, "MYFISH_VIEW_DENIED");
  assert.equal(calls.length, before, "refused controlled calls never reach the inner client");
});

test("searchMemories and readMemory stay inside the audience subtree and carry read permits", async () => {
  const searchResults = {
    [SELF_ROOT]: [
      { uri: `${SELF_ROOT}/preferences/drink.md`, abstract: "喜欢乌龙茶", score: 0.9 },
      { uri: `${GROUP_ROOT}/leak.md`, abstract: "群记忆", score: 0.99 },
      { uri: "viking://user/other/memories/leak.md", abstract: "越界", score: 0.98 },
    ],
    [GROUP_ROOT]: [
      { uri: `${SELF_ROOT}/profile.md`, abstract: "私聊记忆", score: 0.99 },
      { uri: `${GROUP_ROOT}/notes.md`, abstract: "群约定", score: 0.8 },
    ],
  };
  const handler = ({ path, bodyParsed }) => {
    if (path === "/api/v1/search/find") {
      return { ok: true, status: 200, result: { memories: searchResults[bodyParsed?.target_uri] ?? [] } };
    }
    if (path.startsWith("/api/v1/content/read")) {
      return { ok: true, status: 200, result: "记忆正文：喜欢乌龙茶" };
    }
    return undefined;
  };
  const { runtime, calls } = composeRuntime({
    scopes: { "sess-owner": OWNER_SCOPE, "sess-group": GROUP_SCOPE },
    handler,
  });

  const ownerSearch = await runtime.searchMemories({ query: "drink", dshSessionId: "sess-owner", limit: 5 });
  assert.equal(ownerSearch.ok, true);
  assert.deepEqual(ownerSearch.items, [
    { uri: `${SELF_ROOT}/preferences/drink.md`, abstract: "喜欢乌龙茶", score: 0.9 },
  ]);

  const groupSearch = await runtime.searchMemories({ query: "约定", dshSessionId: "sess-group", limit: 5 });
  assert.equal(groupSearch.ok, true);
  assert.deepEqual(
    groupSearch.items,
    [{ uri: `${GROUP_ROOT}/notes.md`, abstract: "群约定", score: 0.8 }],
    "a group search can never surface self or another audience's memory",
  );

  const searchCalls = calls.filter(call => call.kind === "fetch" && call.path === "/api/v1/search/find");
  assert.deepEqual(searchCalls.map(call => call.bodyParsed.target_uri), [SELF_ROOT, GROUP_ROOT]);
  for (const call of searchCalls) {
    assert.equal("memoryRoots" in call.options, false);
    assert.equal("dshSessionId" in call.options, false);
    assert.equal(call.headers["X-MyFish-Permit"] !== undefined, true, "controlled search carries the read permit");
  }
  const admissionBodies = calls
    .filter(call => call.kind === "fetch" && call.path === "/api/v1/myfish/authority/admit")
    .map(call => call.bodyParsed);
  assert.ok(admissionBodies.length >= 2);
  assert.ok(admissionBodies.every(body => Array.isArray(body.purposes) && body.purposes.join(",") === "read"));

  const ownerRead = await runtime.readMemory({
    uri: `${SELF_ROOT}/preferences/drink.md`,
    dshSessionId: "sess-owner",
    maxChars: 5,
  });
  assert.equal(ownerRead.ok, true);
  assert.equal(ownerRead.uri, `${SELF_ROOT}/preferences/drink.md`);
  assert.equal(ownerRead.content, "记忆正文：");
  assert.equal(ownerRead.truncated, true);

  const before = calls.length;
  const groupSelfRead = await runtime.readMemory({
    uri: `${SELF_ROOT}/profile.md`,
    dshSessionId: "sess-group",
  });
  assert.equal(groupSelfRead.ok, false);
  assert.equal(groupSelfRead.code, "INVALID_URI");
  const traversalRead = await runtime.readMemory({
    uri: `${SELF_ROOT}/../other.md`,
    dshSessionId: "sess-owner",
  });
  assert.equal(traversalRead.ok, false);
  assert.equal(traversalRead.code, "INVALID_URI");
  const peerReadFromOwner = await runtime.readMemory({
    uri: `${GROUP_ROOT}/notes.md`,
    dshSessionId: "sess-owner",
  });
  assert.equal(peerReadFromOwner.ok, false);
  assert.equal(peerReadFromOwner.code, "INVALID_URI");
  assert.equal(calls.length, before, "refused reads never touch the wire");
});

test("rememberFact writes one fact through an independent controlled Session and commits it", async () => {
  const { runtime, calls, authority } = composeRuntime({ scopes: { "sess-owner": OWNER_SCOPE } });

  const first = await runtime.rememberFact({
    content: "主人喜欢乌龙茶",
    dshSessionId: "sess-owner",
    categoryHint: "偏好",
  });
  assert.deepEqual(first, { ok: true, status: "queued" });

  const adds = calls.filter(call => call.kind === "add");
  assert.equal(adds.length, 1);
  assert.match(adds[0].sessionId, /^myfish-brain-remember-[0-9a-f-]{36}$/u);
  assert.equal(adds[0].payload.role, "user");
  assert.ok(adds[0].payload.parts[0].text.includes("主人喜欢乌龙茶"));
  assert.ok(adds[0].payload.parts[0].text.includes("偏好"));

  const ensure = calls.find(call => call.kind === "ensure");
  assert.equal(ensure.sessionId, adds[0].sessionId);
  assert.equal(ensure.memoryPolicy.self.enabled, true);
  assert.equal(ensure.memoryPolicy.peer.enabled, false);

  const commits = calls.filter(call => call.kind === "commit");
  assert.equal(commits.length, 1);
  assert.equal(commits[0].sessionId, adds[0].sessionId);
  assert.equal("dshSessionId" in commits[0].options, false);
  assert.equal(commits[0].options.memoryPolicy.self.enabled, true);
  assert.equal(commits[0].options.memoryPolicy.peer.enabled, false);
  assert.equal(commits[0].options.extraHeaders["X-MyFish-Permit"], "p-test");
  assert.ok(authority.seen.includes("sess-owner"), "the commit permit is looked up by the real DSH session id");
  const commitAdmission = calls.find(call => call.kind === "fetch"
    && call.path === "/api/v1/myfish/authority/admit"
    && Array.isArray(call.bodyParsed?.purposes)
    && call.bodyParsed.purposes.includes("extract"));
  assert.ok(commitAdmission, "the commit permit is admitted with extract+merge");
  assert.deepEqual(commitAdmission.bodyParsed.purposes, ["extract", "merge"]);

  const second = await runtime.rememberFact({ content: "主人周六休息", dshSessionId: "sess-owner" });
  assert.equal(second.ok, true);
  assert.equal(second.status, "queued");
  const sessionIds = calls.filter(call => call.kind === "add").map(call => call.sessionId);
  assert.equal(sessionIds.length, 2);
  assert.notEqual(sessionIds[0], sessionIds[1], "every fact gets its own controlled Session");
  assert.ok(sessionIds.every(id => id.startsWith("myfish-brain-remember-")));
});

test("rememberFact fails closed for non owner-private audiences and invalid content", async () => {
  const { runtime, calls } = composeRuntime({
    scopes: {
      "sess-owner": OWNER_SCOPE,
      "sess-group": GROUP_SCOPE,
      "sess-mixed": MIXED_SCOPE,
    },
  });

  assert.deepEqual(
    await runtime.rememberFact({ content: "群聊写入", dshSessionId: "sess-group" }),
    { ok: false, status: "failed", code: "OWNER_PRIVATE_REQUIRED" },
  );
  assert.deepEqual(
    await runtime.rememberFact({ content: "混合受众写入", dshSessionId: "sess-mixed" }),
    { ok: false, status: "failed", code: "OWNER_PRIVATE_REQUIRED" },
  );
  assert.deepEqual(
    await runtime.rememberFact({ content: "x", dshSessionId: "sess-unknown" }),
    { ok: false, status: "failed", code: "SCOPE_UNAVAILABLE" },
  );
  assert.deepEqual(
    await runtime.rememberFact({ content: "   ", dshSessionId: "sess-owner" }),
    { ok: false, status: "failed", code: "INVALID_CONTENT" },
  );
  assert.deepEqual(
    await runtime.rememberFact({ content: "x".repeat(2001), dshSessionId: "sess-owner" }),
    { ok: false, status: "failed", code: "CONTENT_TOO_LONG" },
  );
  assert.equal(calls.length, 0, "every fail-closed remember returns before any wire call");
});

test("rememberFact degrades gracefully when OV is unreachable or strict-v2 has no source", async () => {
  const unreachable = composeRuntime({
    scopes: { "sess-owner": OWNER_SCOPE },
    health: { ok: false, status: 0 },
  });
  assert.deepEqual(
    await unreachable.runtime.rememberFact({ content: "主人喜欢乌龙茶", dshSessionId: "sess-owner" }),
    { ok: false, status: "failed", code: "OV_UNAVAILABLE" },
  );
  assert.equal(
    unreachable.calls.some(call => call.kind === "add" || call.kind === "commit"),
    false,
    "an unreachable provider never receives the fact",
  );

  const { inner, calls } = recordingInner();
  const strictClient = createBrokerClient(
    createMyFishBroker({ policy: { allowedOps: ALLOWED_OPS } }),
    inner,
  );
  const strictRuntime = new OpenVikingRuntime(strictClient, OWNER_CONFIG, silent, null, null, {
    resolveMemoryScope: () => OWNER_SCOPE,
    control: {
      mode: "myfish_strict_v2",
      strictEnabled: true,
      strictInputs: async () => null,
    },
  });
  assert.deepEqual(
    await strictRuntime.rememberFact({ content: "主人喜欢乌龙茶", dshSessionId: "sess-owner" }),
    { ok: false, status: "local_only", code: "STRICT_SOURCE_UNAVAILABLE" },
  );
  assert.equal(calls.length, 0, "a strict cold start writes nothing before a canonical source exists");
});

test("forgetMemory deletes one owner-private leaf with the write permit and refuses unsafe targets", async () => {
  const { runtime, calls } = composeRuntime({
    scopes: { "sess-owner": OWNER_SCOPE, "sess-group": GROUP_SCOPE },
  });
  const target = `${SELF_ROOT}/preferences/drink.md`;

  const deleted = await runtime.forgetMemory({ uri: target, dshSessionId: "sess-owner" });
  assert.deepEqual(deleted, { ok: true, uri: target });

  const admission = calls.find(call => call.kind === "fetch" && call.path === "/api/v1/myfish/authority/admit");
  assert.ok(admission, "the write permit is admitted before the delete");
  assert.deepEqual(admission.bodyParsed.purposes, ["write"]);
  const deletion = calls.find(call => call.kind === "fetch" && call.method === "DELETE");
  assert.ok(deletion);
  assert.equal(deletion.path, `/api/v1/fs?uri=${encodeURIComponent(target)}&recursive=false`);
  assert.equal(deletion.headers["X-MyFish-Permit"], "p-test");
  assert.equal("dshSessionId" in deletion.options, false);
  assert.equal("memoryRoots" in deletion.options, false);

  const before = calls.length;
  assert.deepEqual(
    await runtime.forgetMemory({ uri: `${GROUP_ROOT}/notes.md`, dshSessionId: "sess-group" }),
    { ok: false, code: "OWNER_PRIVATE_REQUIRED" },
  );
  assert.deepEqual(
    await runtime.forgetMemory({ uri: target, dshSessionId: "sess-unknown" }),
    { ok: false, code: "SCOPE_UNAVAILABLE" },
  );
  for (const uri of [
    SELF_ROOT,
    `${SELF_ROOT}/`,
    `${SELF_ROOT}/preferences`,
    `${SELF_ROOT}/../other.md`,
    "viking://user/other/memories/profile.md",
    `${SELF_ROOT}/*.md`,
    `${GROUP_ROOT}/notes.md`,
  ]) {
    assert.deepEqual(
      await runtime.forgetMemory({ uri, dshSessionId: "sess-owner" }),
      { ok: false, code: "INVALID_URI" },
      uri,
    );
  }
  assert.equal(calls.length, before, "refused forgets never touch the wire");
});

test("searchMemories and readMemory fail closed without a scope and degrade on provider failure", async () => {
  const noScope = composeRuntime({ scopes: {} });
  assert.deepEqual(
    await noScope.runtime.searchMemories({ query: "x", dshSessionId: "sess-none" }),
    { ok: false, code: "SCOPE_UNAVAILABLE" },
  );
  assert.deepEqual(
    await noScope.runtime.readMemory({ uri: `${SELF_ROOT}/profile.md`, dshSessionId: "sess-none" }),
    { ok: false, code: "SCOPE_UNAVAILABLE" },
  );
  assert.equal(noScope.calls.length, 0);

  const readDenied = composeRuntime({
    scopes: { "sess-owner": { kind: "scoped", allow_self: true, peer_ids: [], allow_read: false } },
  });
  assert.deepEqual(
    await readDenied.runtime.searchMemories({ query: "x", dshSessionId: "sess-owner" }),
    { ok: false, code: "READ_NOT_ALLOWED" },
  );
  assert.deepEqual(
    await readDenied.runtime.readMemory({ uri: `${SELF_ROOT}/profile.md`, dshSessionId: "sess-owner" }),
    { ok: false, code: "READ_NOT_ALLOWED" },
  );
  assert.equal(readDenied.calls.length, 0);

  const down = composeRuntime({
    scopes: { "sess-owner": OWNER_SCOPE },
    permitsEnabled: false,
    handler: ({ path }) => (path === "/api/v1/search/find" || path.startsWith("/api/v1/content/read")
      ? { ok: false, status: 0 }
      : undefined),
  });
  assert.deepEqual(
    await down.runtime.searchMemories({ query: "x", dshSessionId: "sess-owner" }),
    { ok: false, code: "OV_UNAVAILABLE" },
  );
  assert.deepEqual(
    await down.runtime.readMemory({ uri: `${SELF_ROOT}/profile.md`, dshSessionId: "sess-owner" }),
    { ok: false, code: "OV_UNAVAILABLE" },
  );
});

test("searchMemories bounds and drops malformed results even when the server misbehaves", async () => {
  const many = Array.from({ length: 18 }, (_, index) => ({
    uri: `${SELF_ROOT}/preferences/item-${index}.md`,
    abstract: `条目 ${index}`,
    score: 1 - index / 100,
  }));
  const handler = ({ path, bodyParsed }) => {
    if (path === "/api/v1/search/find") {
      return {
        ok: true,
        status: 200,
        result: {
          memories: [
            ...many,
            { uri: `${SELF_ROOT}/preferences/item-a.md?x=1`, abstract: "query smuggling" },
            { uri: 42, abstract: "not a uri" },
            { uri: `${GROUP_ROOT}/leak.md`, abstract: "wrong audience" },
            { uri: `${SELF_ROOT}/profile.md`, abstract: "x".repeat(500), score: 2 },
            { uri: `${SELF_ROOT}/entities/owner.md`, abstract: "无分数条目", score: "not-a-number" },
          ],
        },
      };
    }
    return undefined;
  };
  const { runtime, calls } = composeRuntime({
    scopes: { "sess-owner": OWNER_SCOPE },
    handler,
  });
  const result = await runtime.searchMemories({ query: "x", dshSessionId: "sess-owner", limit: 500 });
  assert.equal(result.ok, true);
  assert.equal(result.items.length, 20, "results are bounded by the max limit");
  assert.ok(result.items.every(item => typeof item.uri === "string" && item.uri.startsWith(`${SELF_ROOT}/`)));
  const profile = result.items.find(item => item.uri === `${SELF_ROOT}/profile.md`);
  assert.ok(profile, "a valid result survives the malformed ones");
  assert.equal(profile.abstract.length, 300, "abstracts are bounded");
  assert.equal(profile.score, 2);
  const searchCall = calls.find(call => call.kind === "fetch" && call.path === "/api/v1/search/find");
  assert.equal(searchCall.bodyParsed.limit, 20, "the requested limit is clamped before the wire");
  const noScore = result.items.find(item => item.uri === `${SELF_ROOT}/entities/owner.md`);
  assert.ok(noScore, "valid entries without a usable score still survive");
  assert.equal("score" in noScore, false, "a non-numeric score is dropped");
});

test("the openvikingMemory runtime port keeps its original methods alongside the new ones", () => {
  const { runtime } = composeRuntime({ scopes: { "sess-owner": OWNER_SCOPE } });
  for (const name of [
    "getControlSnapshot", "checkHealthNow", "triggerDrainNow", "syncOwnerProfile",
    "searchMemories", "readMemory", "rememberFact", "forgetMemory",
  ]) {
    assert.equal(typeof runtime[name], "function", name);
  }
  assert.equal(createMyFishBroker({ policy: {} }).allowsMcp(), false);
  assert.equal(createMyFishBroker({ policy: { allowMcp: false } }).allowsMcp(), false);
});
