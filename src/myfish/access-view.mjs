/**
 * myfish Broker/AccessView layer (R4 详案 W1, 接口契约 §9.1). DSH-my-fish R4 fork delta.
 *
 * Every OpenViking entry (search, content read, fs list, skills, status, session
 * ensure/metadata, capture write, commit, health, pending-queue replay) passes
 * through this layer BEFORE the provider call: an opaque short-lived AccessView
 * is opened per operation and denied views never reach the wire. Without a
 * broker the plugin behaves byte-identically to upstream 0.5.24 (the layer is
 * dormant), which is what the plain isolated assemblies of earlier waves run.
 *
 * Fail-closed rules: unknown ops/paths are denied; views expire; the deny list
 * (source tombstones, see revocation.mjs) blocks reads and writes for the
 * affected scope before any request; per-op call/byte budgets are enforced
 * before the request, not reconciled afterwards. No response body is retained.
 */

import { permitFamilyFor } from "./permit.mjs";
import { canonicalSentPayload } from "./capture.mjs";

export const VIEW_TTL_MS = 30_000;

const MEMORY_SEGMENT_RE = /^[A-Za-z0-9_.@-]{1,128}$/u;
// `?`, `#`, `%`, `*`, backslash and control characters never belong in a
// controlled memory URI: percent-encoding could smuggle `..` past a raw string
// check, `*` is a glob, and the rest are transport delimiters.
const MEMORY_URI_UNSAFE_RE = /[\u0000-\u001F\u007F\\?#%*]/u;
const MEMORY_DIR_NAMES = new Set(["profile", "preferences", "entities", "events", "experiences", "trajectories"]);
const MEMORY_SEARCH_MAX_QUERY_CHARS = 500;
const MEMORY_SEARCH_DEFAULT_LIMIT = 8;
const MEMORY_SEARCH_MAX_LIMIT = 20;

/** A single safe memory identifier (subject or peer id); never `.`/`..`. */
export function isSafeMemoryId(value) {
  return typeof value === "string" && value !== "." && value !== ".." && MEMORY_SEGMENT_RE.test(value);
}

/**
 * The exact `memories/` roots an audience may touch. A group scope only ever
 * gets its peers' roots — it can never name the self root.
 */
export function memoryRootsForScope(subject, scope) {
  if (!isSafeMemoryId(subject) || !scope || typeof scope !== "object") return [];
  const roots = [];
  if (scope.allow_self === true) roots.push(`viking://user/${subject}/memories`);
  const peers = Array.isArray(scope.peer_ids) ? scope.peer_ids : [];
  for (const peerId of peers) {
    if (!isSafeMemoryId(peerId)) continue;
    const root = `viking://user/${subject}/peers/${peerId}/memories`;
    if (!roots.includes(root)) roots.push(root);
  }
  return roots;
}

/** Normalize an allow-list of memory roots; invalid entries narrow it, never widen it. */
export function normalizeMemoryRoots(roots) {
  if (!Array.isArray(roots)) return [];
  const out = [];
  for (const root of roots) {
    if (typeof root !== "string" || root.length === 0 || root.length > 512) continue;
    if (root.endsWith("/") || MEMORY_URI_UNSAFE_RE.test(root)) continue;
    const segments = root.split("/");
    if (segments.length < 5 || segments[0] !== "viking:" || segments[1] !== "" || segments[2] !== "user") continue;
    if (!isSafeMemoryId(segments[3])) continue;
    let normalized = null;
    if (segments.length === 5 && segments[4] === "memories") {
      normalized = `viking://user/${segments[3]}/memories`;
    } else if (segments.length === 7 && segments[4] === "peers" && isSafeMemoryId(segments[5]) && segments[6] === "memories") {
      normalized = `viking://user/${segments[3]}/peers/${segments[5]}/memories`;
    }
    if (normalized !== null && !out.includes(normalized)) out.push(normalized);
  }
  return out;
}

function memoryUriSegments(uri) {
  if (typeof uri !== "string" || uri.length === 0 || uri.length > 1024) return null;
  if (MEMORY_URI_UNSAFE_RE.test(uri) || uri.endsWith("/")) return null;
  const segments = uri.split("/");
  if (segments.length < 4 || segments[0] !== "viking:" || segments[1] !== "" || segments[2] !== "user") return null;
  const parts = segments.slice(3);
  if (parts.length < 2) return null;
  if (parts.some(segment => segment === "" || segment === "." || segment === "..")) return null;
  return parts;
}

/**
 * True when `uri` lies inside one of the normalized memory roots. The default
 * rejects the root itself (a directory); `leafFile` additionally requires the
 * final segment to be a concrete memory file, never a directory bucket.
 */
export function isMemoryUriInRoots(uri, roots, options = {}) {
  const allowRoot = options.allowRoot === true;
  const leafFile = options.leafFile === true;
  if (memoryUriSegments(uri) === null) return false;
  const normalizedRoots = normalizeMemoryRoots(Array.isArray(roots) ? roots : [roots]);
  let matched = null;
  for (const root of normalizedRoots) {
    if (uri === root) {
      if (!allowRoot || leafFile) continue;
      return true;
    }
    if (uri.startsWith(`${root}/`) && (matched === null || root.length > matched.length)) matched = root;
  }
  if (matched === null) return false;
  if (!leafFile) return true;
  const relative = uri.slice(matched.length + 1);
  const leaf = relative.split("/").pop();
  if (typeof leaf !== "string" || leaf === "") return false;
  if (MEMORY_DIR_NAMES.has(leaf)) return false;
  return /\.[A-Za-z0-9]{1,16}$/u.test(leaf);
}

function queryUriFromPath(path, expectedPath) {
  if (typeof path !== "string") return null;
  const parts = path.split("?");
  if (parts.length !== 2 || parts[0] !== expectedPath) return null;
  const uris = new URLSearchParams(parts[1]).getAll("uri");
  return uris.length === 1 ? uris[0] : null;
}

/**
 * The stable OV session id of one session-messages write: the explicit transport option first, else the
 * `/api/v1/sessions/:id/messages` path the replay was built from. Never the actor peer id (`""` / `"unknown"`).
 */
function replaySessionIdFor(options, path) {
  if (typeof options?.ovSessionId === "string" && options.ovSessionId !== "") return options.ovSessionId;
  const match = /^\/api\/v1\/sessions\/([^/]+)\/messages$/u.exec(typeof path === "string" ? path : "");
  if (match === null) return "";
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return "";
  }
}

function deleteUriFromPath(path) {
  if (typeof path !== "string") return null;
  const parts = path.split("?");
  if (parts.length !== 2 || parts[0] !== "/api/v1/fs") return null;
  const params = new URLSearchParams(parts[1]);
  for (const key of params.keys()) {
    if (key !== "uri" && key !== "recursive") return null;
  }
  const uris = params.getAll("uri");
  const recursive = params.getAll("recursive");
  if (uris.length !== 1 || recursive.length !== 1 || recursive[0] !== "false") return null;
  return uris[0];
}

/** The operation each wire entry maps to. `unknown` is denied by default. */
export function operationOfCall(kind, path, method = "GET") {
  if (kind === "health") return "health";
  if (kind === "session.ensure") return "session.ensure";
  if (kind === "session.metadata") return "session.metadata";
  if (kind === "capture.write") return "capture.write";
  if (kind === "commit") return "commit";
  if (kind === "fetch") {
    if (typeof path !== "string") return "unknown";
    // The pending-queue replay drives addMessage/commit through fetchJSON: same ops as the direct methods.
    const sessionMessage = /^\/api\/v1\/sessions\/[^/]+\/messages$/u.exec(path);
    if (sessionMessage !== null) return method === "POST" ? "capture.write" : "unknown";
    const sessionCommit = /^\/api\/v1\/sessions\/[^/]+\/commit$/u.exec(path);
    if (sessionCommit !== null) return method === "POST" ? "commit" : "unknown";
    const sessionOne = /^\/api\/v1\/sessions\/[^/]+$/u.exec(path);
    if (sessionOne !== null) return method === "GET" ? "session.metadata" : "unknown";
    if (path === "/api/v1/sessions") return method === "POST" ? "session.ensure" : "unknown";
    if (path.startsWith("/api/v1/search/")) return "search";
    if (path.startsWith("/api/v1/content/read")) return "read";
    if (path.startsWith("/api/v1/fs/ls")) return "list";
    // docs #60: single-leaf memory forget rides the fs delete endpoint; the
    // same path with any other method stays unknown.
    if (path === "/api/v1/fs" || path.startsWith("/api/v1/fs?")) {
      return method === "DELETE" ? "fs.delete" : "unknown";
    }
    if (path.startsWith("/api/v1/skills")) return "skills";
    if (path.startsWith("/api/v1/system/status")) return "status";
    if (path.startsWith("/api/v1/myfish/authority/")) return "authority";
    return "unknown";
  }
  return "unknown";
}

/**
 * The broker: single owner of view issuance, pre-flight budgets and the deny
 * list. The isolated R4 host constructs it with its own authority inputs; the
 * myfish layer never trusts a caller-supplied "already authorized" flag.
 */
export function createMyFishBroker(options = {}) {
  const policy = options.policy ?? {};
  // R4/R5 closeout (package B): server-side permit acquisition. When wired,
  // gated memory ops acquire a server-issued permit before the wire; without
  // it the OpenViking fork's storage gate denies the protected surface.
  const permits = options.permits ?? null;
  const allowed = policy.allowedOps instanceof Set ? policy.allowedOps : new Set(policy.allowedOps ?? [
    "health", "session.ensure", "session.metadata", "status", "skills", "read", "list", "search", "capture.write", "commit", "fs.delete",
  ]);
  const maxCallsPerOp = { ...(policy.maxCallsPerOp ?? {}) };
  const maxBytesPerOp = { ...(policy.maxBytesPerOp ?? {}) };
  const meters = new Map();
  const now = options.now ?? (() => Date.now());
  const views = new Map();
  let viewSeq = 0;
  // Deny list injected from revocation.mjs (durable tombstones; see below).
  const deny = options.denyList ?? null;

  const meterOf = (op) => {
    let meter = meters.get(op);
    if (!meter) meters.set(op, (meter = { calls: 0, bytes: 0, denied: 0 }));
    return meter;
  };

  const overBudget = (op, bytes) => {
    const meter = meterOf(op);
    const callCap = maxCallsPerOp[op];
    const byteCap = maxBytesPerOp[op];
    if (Number.isFinite(callCap) && meter.calls >= callCap) return "calls";
    if (Number.isFinite(byteCap) && meter.bytes + bytes > byteCap) return "bytes";
    return null;
  };

  return {
    /** Opens an opaque view or refuses. A refused view produces `null` — never a passthrough. */
    openView({ op, path, subject = "unknown", purpose = "unspecified", audience = "unauthorized", bytes = 0, memoryRoots = null }) {
      if (!allowed.has(op) || op === "unknown") {
        meterOf(op === "unknown" ? "unknown" : op).denied++;
        return null;
      }
      // docs #60: a memory forget must be a single non-recursive leaf inside a
      // memories/ root the audience is allowed to touch. The broker refuses
      // before any view exists, so no directory/root/recursive/traversal call
      // can ever reach the wire.
      if (op === "fs.delete") {
        const uri = deleteUriFromPath(path);
        if (uri === null || !isMemoryUriInRoots(uri, normalizeMemoryRoots(memoryRoots), { leafFile: true })) {
          meterOf(op).denied++;
          return null;
        }
      }
      // Controlled memory reads pass their audience roots; the same subtree
      // rule applies before the view opens. Ordinary profile/recall reads do
      // not pass roots and keep their existing path.
      if (op === "read" && memoryRoots !== null && memoryRoots !== undefined) {
        const uri = queryUriFromPath(path, "/api/v1/content/read");
        if (uri === null || !isMemoryUriInRoots(uri, normalizeMemoryRoots(memoryRoots), { allowRoot: false })) {
          meterOf(op).denied++;
          return null;
        }
      }
      const deniedBy = deny?.blocked?.({ op, subject, audience });
      if (deniedBy) {
        meterOf(op).denied++;
        return null;
      }
      const budget = overBudget(op, bytes);
      if (budget !== null) {
        meterOf(op).denied++;
        return null;
      }
      const view = {
        id: `view-${++viewSeq}`,
        op,
        path,
        subject,
        purpose,
        audience,
        issued_at_ms: now(),
        expires_at_ms: now() + VIEW_TTL_MS,
        bytes,
      };
      views.set(view.id, view);
      return Object.freeze({ ...view });
    },

    /** Whether a capture authority was configured (without one, direct addMessage keeps upstream semantics). */
    hasCapturePolicy: options.authorizeCapture !== undefined,

    /** Confirms the view is still live right now (used immediately before the wire call). */
    useView(view) {
      if (!view || !views.has(view.id)) return false;
      if (now() > view.expires_at_ms) {
        views.delete(view.id);
        return false;
      }
      const meter = meterOf(view.op);
      meter.calls++;
      meter.bytes += view.bytes || 0;
      views.delete(view.id);
      return true;
    },

    /** The runtime's capture gate (see capture.mjs): canonical capture only, dedup inside. */
    authorizeCapture: options.authorizeCapture ?? (() => false),

    /**
     * Returns the payload the provider may store for an admitted event (the canonical raw text), or null to keep the
     * captured payload. The broker never authors content: the host authority supplies the verbatim inbound.
     */
    capturePayload: options.capturePayload ?? (() => null),

    /**
     * Re-checks a deferred capture during pending-queue replay: `allow` (strip provenance and write), `pending` (keep
     * the item queued, retryable) or `deny` (drop it). Never authorizes a write the authority has not confirmed.
     */
    captureReplay: options.captureReplay ?? (() => "deny"),

    /** Gate a restored queue entry, including its provenance, before any replay wire attempt. */
    allowRestore: entry => typeof deny?.allowRestore !== "function" || deny.allowRestore(entry) === true,

    /** Whether the broker-gated assembly may mount the MCP bridge at all (fail-closed default: no). */
    allowsMcp: () => policy.allowMcp === true,

    meters() {
      const out = {};
      for (const [op, meter] of meters) out[op] = { ...meter };
      return out;
    },

    /** Wire-facing deny check for direct client methods (addMessage/commit carry the session subject). */
    blocked: (query) => deny?.blocked?.(query) ?? false,

    /** Structured diagnostics sink (capability mismatches); a no-op when the host wired none. */
    log: typeof options.log === "function" ? options.log : () => {},

    /** Server-side permit acquisition (null when the admission feature is off). */
    permits,
  };
}

/**
 * Wraps the upstream OpenVikingClient: every method opens a view first and only
 * calls the inner client when the broker confirms the view. Denied entries
 * return the same shaped failure the HTTP layer would (ok:false, code) — the
 * runtime treats them like any other provider refusal, never a silent success.
 */
export function createBrokerClient(broker, inner) {
  const refuse = (code) => ({ ok: false, status: 0, error: { code, message: `myfish broker denied: ${code}` } });
  const permits = broker?.permits ?? null;
  // R4/R5 closeout (package B): acquire the server-side permit for gated
  // memory ops before the guard/wire. The lookup is keyed by the ACTUAL DSH
  // session id (its own authority tuple), never by the OV session id or by the
  // peer/request identity on the wire. Unknown/authority paths never carry a
  // permit.
  //
  // With the feature enabled this is fail-closed BEFORE the wire: a missing
  // permit refuses the call instead of sending a headerless request that only
  // a misconfigured server would let through. With the feature off (permits
  // null) the behaviour is byte-identical to upstream: no header, no gate.
  async function permitHeaderFor(op, method, path, dshSessionId) {
    if (permits === null) return {};
    const family = permitFamilyFor(op, method, path);
    if (family === null) return {};
    const permitId = typeof dshSessionId === "string" && dshSessionId !== ""
      ? await permits.permitFor(dshSessionId, family)
      : null;
    if (permitId === null) throw new Error("MYFISH_PERMIT_UNAVAILABLE");
    return { "X-MyFish-Permit": permitId };
  }

  /** Remove the internal DSH session id and audience roots before a request reaches the transport. */
  function withoutSessionBinding(options) {
    if (options === null || typeof options !== "object") return options;
    if (!("dshSessionId" in options) && !("memoryRoots" in options) && !("ovSessionId" in options)) return options;
    const { dshSessionId: _dshSessionId, memoryRoots: _memoryRoots, ovSessionId: _ovSessionId, ...rest } = options;
    return rest;
  }
  const brokerLog = (stage, data) => {
    try {
      broker?.log?.(stage, data);
    } catch {
      // Diagnostics never block or fail a capture write.
    }
  };
  const carriesDeliveryMetadata = value => (
    value !== null && typeof value === "object"
    && value.delivery_metadata !== null && typeof value.delivery_metadata === "object"
  );
  const deliveryMetadataAcknowledged = response => (
    response?.result?.delivery_metadata_saved === true
    || response?.result?.delivery_metadata_supported === true
  );
  /**
   * #106: an old OpenViking server accepts the body but silently drops `delivery_metadata`. After a successful
   * write carrying it, require the explicit capability acknowledgement; without one log a structured
   * `capability_mismatch` but never block/retry the plain text write.
   */
  const reportDeliveryMetadataCapability = (payload, response, sessionId) => {
    if (!carriesDeliveryMetadata(payload) || response?.ok !== true) return;
    if (deliveryMetadataAcknowledged(response)) return;
    brokerLog("capability_mismatch", {
      capability: "delivery_metadata",
      sessionId: typeof sessionId === "string" ? sessionId : "",
      status: Number(response?.status) || 0,
    });
  };
  // Status 0 is the queue's retryable class: the item stays pending and is re-checked later, unlike a closed denial.
  const refuseRetryable = (code) => ({ ok: false, status: 0, retryable: true, error: { code, message: `myfish broker deferred: ${code}`, details: { retryable: true } } });
  const guard = (kind, path, bytes, extra = {}, method = "GET") => {
    const view = broker.openView({ op: operationOfCall(kind, path, method), path, bytes, ...extra });
    if (!view) return null;
    if (!broker.useView(view)) return null;
    return view;
  };
  const api = {
    get connected() { return inner.connected; },
    config: inner.config,
    async healthResult() {
      if (!guard("health", "/health")) return refuse("MYFISH_VIEW_DENIED");
      return inner.healthResult();
    },
    async ensureSessionResult(sessionId, actorPeerId, memoryPolicy = null) {
      if (!guard("session.ensure", "/api/v1/sessions", 0, { subject: sessionId })) return refuse("MYFISH_VIEW_DENIED");
      return inner.ensureSessionResult(sessionId, actorPeerId, memoryPolicy);
    },
    async getSession(sessionId, actorPeerId) {
      if (!guard("session.metadata", `/api/v1/sessions/${sessionId}`, 0, { subject: sessionId })) return refuse("MYFISH_VIEW_DENIED");
      return inner.getSession(sessionId, actorPeerId);
    },
    async addMessage(sessionId, payload, actorPeerId) {
      const bytes = Buffer.byteLength(JSON.stringify(payload ?? {}), "utf8");
      // Durable deny FIRST: a payload citing a tombstoned source never reaches the capture gate or the wire, even on the
      // direct path that skips the runtime's event gate.
      if (broker.blocked({ op: "capture.write", subject: sessionId, body: typeof payload === "object" ? JSON.stringify(payload) : String(payload ?? "") })) {
        return refuse("MYFISH_RESTORE_DENIED");
      }
      // Capture policy first — but only when the host configured one; without it the
      // upstream direct-write semantics are preserved (the runtime gate is the R4 path).
      if (broker.hasCapturePolicy && broker.authorizeCapture({ payload, sessionId }) !== true) return refuse("MYFISH_CAPTURE_NOT_CANONICAL");
      if (!guard("capture.write", `/api/v1/sessions/${sessionId}/messages`, bytes, { subject: sessionId }, "POST")) return refuse("MYFISH_VIEW_DENIED");
      const response = await inner.addMessage(sessionId, payload, actorPeerId);
      reportDeliveryMetadataCapability(payload, response, sessionId);
      return response;
    },
    async commitSession(sessionId, actorPeerId, options) {
      if (!guard("commit", `/api/v1/sessions/${sessionId}/commit`, 0, { subject: sessionId }, "POST")) return refuse("MYFISH_VIEW_DENIED");
      // Package B: the queued commit's scope must match a durable server-side
      // grant. The admission (and its extract/merge permit) goes out first;
      // the admission is looked up by the actual DSH session id carried in
      // the options, never by the derived OV session id on the wire path.
      let extraHeaders = {};
      try {
        extraHeaders = await permitHeaderFor("commit", "POST", `/api/v1/sessions/${sessionId}/commit`, options?.dshSessionId);
      } catch (error) {
        return refuse("MYFISH_PERMIT_UNAVAILABLE");
      }
      return inner.commitSession(sessionId, actorPeerId, { ...withoutSessionBinding(options), extraHeaders });
    },
    async fetchJSON(path, init, options) {
      let nextInit = init;
      let body = typeof init?.body === "string" ? init.body : "";
      const method = typeof init?.method === "string" ? init.method : "GET";
      const subject = options?.actorPeerId ?? "unknown";
      const replaySessionId = replaySessionIdFor(options, path);
      // Deferred assistant capture: the pending queue replays the payload through this path. Re-check the authority
      // (the Outbox receipt may have become `sent` since the event), strip the internal provenance, and only then guard
      // and forward. A still-pending item returns a retryable refusal so the queue keeps it instead of dropping or
      // writing it early.
      if (body !== "") {
        let parsed;
        try { parsed = JSON.parse(body); } catch { parsed = undefined; }
        if (parsed && typeof parsed === "object" && parsed.myfish_capture) {
          // The dedup/replay identity is the stable OV session id (explicit option or the messages path), never
          // the actor peer id: `""`/`"unknown"` would collide every session's capture key.
          const result = broker.captureReplay({ payload: parsed, sessionId: replaySessionId });
          // Backward compatible: legacy brokers answer "allow" / "pending" / "deny" strings; the multi-bubble
          // authority (docs #32) answers `{ decision: "allow", text }` with the aggregate of the actually sent bubbles.
          const decision = typeof result === "string" ? result : result?.decision;
          const authoritativeText = result !== null && typeof result === "object" ? result?.text : undefined;
          if (decision === "pending") return refuseRetryable("MYFISH_CAPTURE_PENDING");
          if (decision !== "allow") return { ok: false, status: 403, error: { code: "MYFISH_CAPTURE_NOT_CANONICAL", message: "myfish broker denied: MYFISH_CAPTURE_NOT_CANONICAL" } };
          const { myfish_capture: _provenance, ...rest } = parsed;
          // The authority's aggregate of the sent bubbles replaces whatever the deferred payload carried: tool-call
          // skeletons have no text, and drafts of interrupted bubbles must never be written.
          const canonical = typeof authoritativeText === "string" && authoritativeText !== ""
            ? canonicalSentPayload(rest, { text: authoritativeText })
            : null;
          const outgoing = canonical ?? rest;
          // A turn whose bubbles were all dropped/withdrawn has no authoritative text, and a tool-only skeleton has no
          // parts: never write an empty message. Denying is non-retryable, so the dead entry leaves the queue instead
          // of blocking the entries behind it.
          const hasNonEmptyText = (Array.isArray(outgoing.parts) && outgoing.parts.some(part => part?.type === "text" && typeof part.text === "string" && part.text !== ""))
            || (typeof outgoing.content === "string" && outgoing.content !== "");
          if (!hasNonEmptyText) {
            return { ok: false, status: 403, error: { code: "MYFISH_CAPTURE_NOT_CANONICAL", message: "myfish broker denied: MYFISH_CAPTURE_NOT_CANONICAL" } };
          }
          body = JSON.stringify(outgoing);
          nextInit = { ...(init ?? {}), body };
        }
      }
      // Restore gate: a replayed/committed payload citing a denied source never reaches the wire.
      const op = operationOfCall("fetch", path, method);
      if (broker.blocked({ op, subject, body })) return refuse("MYFISH_RESTORE_DENIED");
      // docs #60: a controlled memory search carries its audience roots in the
      // options; the broker refuses any target outside them before the view.
      if (op === "search" && Array.isArray(options?.memoryRoots)) {
        let targetUri = null;
        try { targetUri = JSON.parse(body)?.target_uri; } catch { targetUri = null; }
        if (!isMemoryUriInRoots(targetUri, normalizeMemoryRoots(options.memoryRoots), { allowRoot: true })) {
          return refuse("MYFISH_VIEW_DENIED");
        }
      }
      if (!guard("fetch", path, Buffer.byteLength(body, "utf8"), { subject, audience: options?.audience, memoryRoots: options?.memoryRoots }, method)) {
        return refuse("MYFISH_VIEW_DENIED");
      }
      // Package B: gated memory surfaces carry the server-issued permit,
      // looked up by the actual DSH session id in the call options (never
      // forwarded to the transport as an identity).
      let permitExtra = {};
      try {
        permitExtra = await permitHeaderFor(op, method, path, options?.dshSessionId);
      } catch (error) {
        return refuse("MYFISH_PERMIT_UNAVAILABLE");
      }
      if (Object.keys(permitExtra).length > 0) {
        nextInit = { ...(nextInit ?? {}), headers: { ...(nextInit?.headers ?? {}), ...permitExtra } };
      }
      const response = await inner.fetchJSON(path, nextInit, withoutSessionBinding(options));
      if (op === "capture.write") {
        let written;
        try { written = JSON.parse(body); } catch { written = undefined; }
        reportDeliveryMetadataCapability(written, response, replaySessionId);
      }
      return response;
    },

    /**
     * docs #60: controlled memory search. The caller passes the audience roots
     * it derived from the bound memory scope; everything else is refused here
     * and again by the broker's view gate (read permit on the wire).
     */
    async searchMemories({ query, targetUri, limit, dshSessionId, memoryRoots } = {}) {
      const roots = normalizeMemoryRoots(memoryRoots);
      const trimmed = typeof query === "string" ? query.trim() : "";
      if (trimmed === "" || trimmed.length > MEMORY_SEARCH_MAX_QUERY_CHARS) return refuse("MYFISH_VIEW_DENIED");
      if (!isMemoryUriInRoots(targetUri, roots, { allowRoot: true })) return refuse("MYFISH_VIEW_DENIED");
      const boundedLimit = Number.isInteger(limit) && limit > 0
        ? Math.min(limit, MEMORY_SEARCH_MAX_LIMIT)
        : MEMORY_SEARCH_DEFAULT_LIMIT;
      const body = JSON.stringify({ query: trimmed, target_uri: targetUri, limit: boundedLimit, score_threshold: 0 });
      return api.fetchJSON("/api/v1/search/find", { method: "POST", body }, { dshSessionId, memoryRoots: roots });
    },

    /** docs #60: one memory file read inside the audience roots (read permit). */
    async readMemory({ uri, dshSessionId, memoryRoots } = {}) {
      const roots = normalizeMemoryRoots(memoryRoots);
      if (!isMemoryUriInRoots(uri, roots, { allowRoot: false })) return refuse("MYFISH_VIEW_DENIED");
      return api.fetchJSON(
        `/api/v1/content/read?uri=${encodeURIComponent(uri)}`,
        {},
        { dshSessionId, memoryRoots: roots },
      );
    },

    /** docs #60: one non-recursive memory leaf deletion (write permit). */
    async deleteMemoryFile({ uri, dshSessionId, memoryRoots } = {}) {
      const roots = normalizeMemoryRoots(memoryRoots);
      if (!isMemoryUriInRoots(uri, roots, { leafFile: true })) return refuse("MYFISH_VIEW_DENIED");
      return api.fetchJSON(
        `/api/v1/fs?uri=${encodeURIComponent(uri)}&recursive=false`,
        { method: "DELETE" },
        { dshSessionId, memoryRoots: roots },
      );
    },
  };
  return api;
}
