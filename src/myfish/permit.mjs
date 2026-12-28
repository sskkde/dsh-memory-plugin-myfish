/**
 * R4/R5 closeout (package B): server-side permit acquisition for the memory
 * plugin.
 *
 * The OpenViking fork's storage gate refuses protected memory reads and
 * derived writes unless the request carries a permit the SERVER issued from a
 * durable admission. This module relays the SA-side authority tuple
 * (subject, scope, sources with generations, policy epoch) to the server's
 * admission endpoint, caches the returned permit per exact tuple, and hands the
 * header value to the broker's wire path. Everything is fail-closed: without
 * a live authority exposing `maintenanceScopeInputs`, without a provable
 * transport identity for `subject`, or without a successful admission, no
 * permit exists and the server denies the memory surface — exactly like every
 * other gate in this plugin.
 *
 * Identity: the admission endpoint binds `subject` to the OV-verified caller
 * (`_require_subject_owner` in the fork's router). The plugin can only prove a
 * matching identity when the wire sends `X-OpenViking-User` (trusted auth
 * mode, see shared/ov-http.mjs). `verifiedSubject` returns that exact value;
 * when it is null (e.g. the deployment only has an API-key-bound identity the
 * plugin cannot map) the manager refuses to admit rather than relying on the
 * server to reject a mismatched tuple.
 *
 * The header carries only the opaque permit id; authorization is decided by
 * the server against its own durable record, never from this plugin's claims.
 */

import { mapV2SourceId } from "./v2-source-id.mjs";

const DEFAULT_TTL_MS = 60_000;
const GATED_PURPOSES = Object.freeze({
  read: Object.freeze(["read"]),
  commit: Object.freeze(["extract", "merge"]),
  // docs #60: explicit memory tools (remember/forget) ride the server's native
  // `write` purpose. The family stays separate from read/commit; it never
  // widens either of those admissions.
  write: Object.freeze(["write"]),
});

export function createAuthorityPermits({
  authority,
  verifiedSubject = () => null,
  strict = null,
  strictRequired = false,
  fetchJSON = null,
  now = () => Date.now(),
  ttlMs = DEFAULT_TTL_MS,
  log = () => {},
} = {}) {
  // Late-bound wire: admissions relay through the brokered client once the
  // plugin composed it, so every admission passes the same view/deny gates
  // as any other wire call. The broker client wins over a direct fetch when
  // both exist: admission must never bypass the broker's own gates.
  let boundFetch = typeof fetchJSON === "function" ? fetchJSON : null;
  let boundClient = null;
  function wireFor() {
    if (boundClient !== null) {
      const fn = boundClient();
      if (fn && typeof fn.fetchJSON === "function") return fn.fetchJSON.bind(fn);
    }
    return boundFetch;
  }
  // The authority may arrive late (cordis lazy resolution); re-read per call.
  // `methodName` is explicit: strict v2 must use `maintenanceScopeInputsV2`
  // and may never silently fall back to the legacy v1 tuple.
  const resolveInputs = (methodName = "maintenanceScopeInputs") => {
    const source = typeof authority === "function" ? authority() : authority;
    return source && typeof source[methodName] === "function" ? source : null;
  };
  // The wire identity the server will verify for this request, or null when
  // the plugin cannot prove it from its own credential configuration.
  const resolveVerifiedSubject = () => {
    try {
      const subject = typeof verifiedSubject === "function" ? verifiedSubject() : verifiedSubject;
      return typeof subject === "string" && subject !== "" ? subject : null;
    } catch {
      return null;
    }
  };
  /** dshSessionId -> { subject, allow_self, peer_ids, sources, policy_epoch } */
  const cache = new Map();
  /** In-flight invalidation generation: any drop/disable makes old admissions stale. */
  let cacheGeneration = 0;
  let disabled = false;
  // Strict v2 state is attached after the brokered client exists; binding
  // validation happens before it. `strictRequired` refuses the v1 fallback
  // when the deployment asked for a binding it could not validate.
  let strictAuthority = strict;
  const strictRequiredFlag = strictRequired === true;

  /**
   * Canonicalize one authority answer. Malformed entries refuse the whole
   * tuple: silently dropping a bad source/peer, defaulting a missing epoch, or
   * keeping only one of two conflicting generations would admit a scope the
   * authority did not actually describe. The SA authority already guarantees a
   * non-empty canonical source list, so an empty/omitted list is an error here.
   */
  async function inputsFor(dshSessionId, methodName = "maintenanceScopeInputs") {
    const source = resolveInputs(methodName);
    if (source === null || typeof dshSessionId !== "string" || dshSessionId === "") return null;
    let inputs;
    try {
      inputs = await source[methodName](dshSessionId);
    } catch (error) {
      log("permit.inputs_error", { error: String(error) });
      return null;
    }
    if (!inputs || typeof inputs !== "object") return null;
    const subject = inputs.subject;
    if (typeof subject !== "string" || subject === "") return null;
    if (typeof inputs.allow_self !== "boolean") return null;
    const allowSelf = inputs.allow_self;
    if (!Array.isArray(inputs.peer_ids) || inputs.peer_ids.some(id => typeof id !== "string" || id === "")) {
      return null;
    }
    const peerIds = [...new Set(inputs.peer_ids)].sort();
    // An empty audience (neither self nor any peer) is not a permission; the
    // server refuses it too, but the plugin never spends an admission on it.
    if (!allowSelf && peerIds.length === 0) return null;
    if (!Number.isInteger(inputs.policy_epoch) || inputs.policy_epoch < 0) return null;
    if (!Array.isArray(inputs.sources) || inputs.sources.length === 0) return null;
    const bySource = new Map();
    for (const entry of inputs.sources) {
      if (!entry || typeof entry !== "object") return null;
      const sourceId = entry.source_id;
      const generation = entry.generation;
      if (typeof sourceId !== "string" || sourceId === "") return null;
      if (!Number.isInteger(generation) || generation < 1) return null;
      // Two generations for the same source are an ambiguous authority
      // answer, not a "latest wins" merge: refuse the tuple.
      if (bySource.has(sourceId)) return null;
      bySource.set(sourceId, generation);
    }
    const sources = [...bySource.entries()]
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
      .map(([source_id, generation]) => ({ source_id, generation }));
    return {
      subject,
      allow_self: allowSelf,
      peer_ids: peerIds,
      sources,
      policy_epoch: inputs.policy_epoch,
    };
  }

  /**
   * The exact tuple the server admitted: subject, audience, source
   * generations and policy epoch all participate. A cached permit is never
   * reused for a different tuple.
   */
  function tupleKeyOf(inputs) {
    return JSON.stringify([
      inputs.subject,
      inputs.allow_self,
      inputs.peer_ids,
      inputs.sources.map(entry => [entry.source_id, entry.generation]),
      inputs.policy_epoch,
    ]);
  }

  function sameTuple(left, right) {
    return left !== null && right !== null && tupleKeyOf(left) === tupleKeyOf(right);
  }

  function bindFetch(fetch) {
    boundFetch = typeof fetch === "function" ? fetch : boundFetch;
  }

  function attachBrokerClient(clientSource) {
    boundClient = typeof clientSource === "function" ? clientSource : null;
  }

  async function admit(inputs, purposes, strictToken = null) {
    const wire = wireFor();
    if (wire === null) return { ok: false, status: 0 };
    // Strict v2 keeps two identities apart: the getter's `subject` is the SA
    // owner (QQ-side), the wire subject is the verified OV alias. The original
    // owner must match the binding exactly; only the outbound body is aliased.
    let wireSources = inputs.sources;
    if (strictToken !== null) {
      if (inputs.subject !== strictToken.ownerId) return { ok: false, status: 0 };
      wireSources = [];
      for (const entry of inputs.sources) {
        const sourceId = mapV2SourceId(entry.source_id);
        if (sourceId === null) return { ok: false, status: 0 };
        wireSources.push({ source_id: sourceId, generation: entry.generation });
      }
    }
    const body = {
      subject: strictToken !== null ? strictToken.subject : inputs.subject,
      purposes: [...purposes],
      allow_self: inputs.allow_self,
      peer_ids: inputs.peer_ids,
      sources: wireSources,
      // v2: never echo the SA epoch; use the server epoch observed from the
      // v2 status/receipt chain.
      policy_epoch: strictToken !== null ? strictToken.epoch : inputs.policy_epoch,
    };
    if (strictToken !== null) body.protocol_version = 2;
    const response = await wire("/api/v1/myfish/authority/admit", {
      method: "POST",
      body: JSON.stringify(body),
    });
    const result = response?.result ?? response?.data ?? null;
    const permit = result?.admission ?? null;
    if (!response.ok || !permit || typeof permit.permit_id !== "string" || permit.permit_id === "") {
      return { ok: false, status: response?.status ?? 0 };
    }
    return { ok: true, permit };
  }

  /**
   * Return a live permit id for one DSH session and purpose family, or null
   * when the feature is off, the transport identity is unprovable, the
   * authority cannot describe the session, the tuple changed while the
   * admission was in flight, or the admission failed. A cached permit is
   * reused only when the same exact tuple and family is still live.
   */
  async function permitFor(dshSessionId, family) {
    const purposes = GATED_PURPOSES[family];
    if (!purposes || disabled) return null;
    if (strictRequiredFlag && strictAuthority === null) {
      log("permit.strict_unavailable", { family });
      return null;
    }
    // v2: replay SA withdrawals and verify the v2 server/owner BEFORE any
    // permit is considered, including a would-be cache hit. A failure here
    // means no new strict permit (the drainer retries).
    let strictToken = null;
    if (strictAuthority !== null) {
      strictToken = await strictAuthority.prepare();
      if (!strictToken || strictToken.ok !== true) {
        log("permit.strict_rejected", { family, code: strictToken?.code ?? "UNKNOWN" });
        return null;
      }
    }
    // Capture the invalidation generation BEFORE any further await.
    const startedAt = cacheGeneration;
    // Never let the server's own 403 be the first line of defence: without a
    // provable wire identity the admission cannot match the bound subject.
    // Strict v2 compares the getter's SA OWNER with the binding owner; the OV
    // alias is only written into the outbound body, never substituted into
    // the tuple.
    const expectedOwner = strictToken !== null ? strictToken.ownerId : resolveVerifiedSubject();
    if (typeof expectedOwner !== "string" || expectedOwner === "") {
      log("permit.subject_unverifiable", { family });
      return null;
    }
    const inputsMethod = strictToken === null ? "maintenanceScopeInputs" : "maintenanceScopeInputsV2";
    let inputs;
    try {
      inputs = await inputsFor(dshSessionId, inputsMethod);
    } catch {
      return null;
    }
    if (disabled || startedAt !== cacheGeneration) return null;
    if (strictToken !== null && !strictAuthority.check(strictToken)) {
      log("permit.strict_changed", { family });
      return null;
    }
    if (strictToken === null && resolveVerifiedSubject() !== expectedOwner) {
      log("permit.subject_unverifiable", { family });
      return null;
    }
    if (inputs === null) return null;
    if (inputs.subject !== expectedOwner) {
      // The original SA owner is not the bound owner. Refuse locally; never
      // substitute the OV alias or rewrite either side's identity.
      log("permit.subject_mismatch", { family });
      return null;
    }
    if (strictToken !== null) {
      // A withdrawal (or owner/status change) can land while the V2 getter
      // was awaited; recheck after that await BEFORE returning a cached permit
      // or spending a new admission.
      const stillStrict = await strictAuthority.recheck(strictToken);
      if (!stillStrict) {
        log("permit.strict_changed", { family });
        return null;
      }
      if (disabled || startedAt !== cacheGeneration) return null;
    }
    const strictKey = strictToken === null
      ? ""
      : `|v2:${strictToken.generation}:${strictToken.fingerprint}:${strictToken.epoch}`;
    const scopeKey = `${tupleKeyOf(inputs)}|${family}${strictKey}`;
    const cached = cache.get(scopeKey);
    if (cached && cached.expiresAt > now() + 5_000) return cached.permitId;
    let admission;
    try {
      admission = await admit(inputs, purposes, strictToken);
    } catch {
      // A transport failure carries provider detail; never surface or log it.
      log("permit.admission_error", { family });
      return null;
    }
    // dropAll()/disable() may have run while the admission was in flight: a
    // revocation must never be repopulated by a stale response.
    if (disabled || startedAt !== cacheGeneration) {
      cache.delete(scopeKey);
      return null;
    }
    if (strictToken !== null) {
      // Re-read the SA withdrawal list and the live owner after the await.
      const stillStrict = await strictAuthority.recheck(strictToken);
      if (!stillStrict) {
        log("permit.strict_changed", { family });
        cache.delete(scopeKey);
        return null;
      }
      if (disabled || startedAt !== cacheGeneration) {
        cache.delete(scopeKey);
        return null;
      }
    }
    if (strictToken === null && resolveVerifiedSubject() !== expectedOwner) {
      log("permit.subject_unverifiable", { family });
      cache.delete(scopeKey);
      return null;
    }
    if (admission === null || admission.ok !== true) {
      log("permit.admission_denied", { family, status: admission?.status ?? 0 });
      cache.delete(scopeKey);
      return null;
    }
    // Re-read the authority after the await: the audience, source
    // generations or policy epoch may have moved while the admission was in
    // flight. A permit for the old tuple is never cached or returned.
    let current;
    try {
      current = await inputsFor(dshSessionId, inputsMethod);
    } catch {
      cache.delete(scopeKey);
      return null;
    }
    if (disabled || startedAt !== cacheGeneration) {
      cache.delete(scopeKey);
      return null;
    }
    if (strictToken !== null) {
      const stillStrict = await strictAuthority.recheck(strictToken);
      if (!stillStrict) {
        log("permit.strict_changed", { family });
        cache.delete(scopeKey);
        return null;
      }
      if (disabled || startedAt !== cacheGeneration) {
        cache.delete(scopeKey);
        return null;
      }
    }
    if (strictToken === null && resolveVerifiedSubject() !== expectedOwner) {
      log("permit.subject_unverifiable", { family });
      cache.delete(scopeKey);
      return null;
    }
    if (!sameTuple(inputs, current) || current.subject !== expectedOwner) {
      log("permit.tuple_changed", { family });
      cache.delete(scopeKey);
      return null;
    }
    cache.set(scopeKey, {
      permitId: admission.permit.permit_id,
      expiresAt: now() + ttlMs,
      scopeKey,
      purposes: [...purposes],
    });
    return admission.permit.permit_id;
  }

  function dropAll() {
    cacheGeneration += 1;
    cache.clear();
  }

  function disable() {
    disabled = true;
    cacheGeneration += 1;
    cache.clear();
  }

  function stats() {
    return { cached: cache.size, disabled };
  }

  function attachStrict(source) {
    strictAuthority = source ?? null;
    if (strictAuthority !== null && typeof strictAuthority.setInvalidateHook === "function") {
      strictAuthority.setInvalidateHook(() => dropAll());
    }
    return strictAuthority;
  }

  return {
    permitFor, dropAll, disable, stats, bindFetch, attachBrokerClient, attachStrict,
    strictSnapshot: () => strictAuthority?.snapshot?.() ?? null,
    _inputsFor: inputsFor,
  };
}

/**
 * Map a broker wire call to the permit family it needs, or null when the call
 * is outside the gated surface (health/status/authority endpoints, sessions
 * metadata, capture writes to session storage).
 */
export function permitFamilyFor(op, method, path) {
  if (typeof path !== "string") return null;
  if (path.startsWith("/api/v1/myfish/authority/")) return null;
  if (op === "read" || op === "list" || op === "search" || op === "skills") return "read";
  // docs #60: a single-leaf memory file deletion is a write-surface call; the
  // server gates DELETE /api/v1/fs on the `write` purpose, never on `read`.
  if (op === "fs.delete") return path === "/api/v1/fs" || path.startsWith("/api/v1/fs?") ? "write" : null;
  if (op === "commit" && method === "POST") return "commit";
  return null;
}
