/**
 * R4/R5 closeout (package B): server-side permit acquisition for the memory
 * plugin.
 *
 * The OpenViking fork's storage gate refuses protected memory reads and
 * derived writes unless the request carries a permit the SERVER issued from a
 * durable admission. This module relays the SA-side authority tuple
 * (subject, scope, sources with generations, policy epoch) to the server's
 * admission endpoint, caches the returned permit per scope, and hands the
 * header value to the broker's wire path. Everything is fail-closed: without
 * a live authority exposing `maintenanceScopeInputs`, or without a successful
 * admission, no permit exists and the server denies the memory surface —
 * exactly like every other gate in this plugin.
 *
 * The header carries only the opaque permit id; authorization is decided by
 * the server against its own durable record, never from this plugin's claims.
 */

const DEFAULT_TTL_MS = 60_000;
const GATED_PURPOSES = Object.freeze({
  read: Object.freeze(["read"]),
  commit: Object.freeze(["extract", "merge"]),
});

export function createAuthorityPermits({
  authority,
  fetchJSON = null,
  now = () => Date.now(),
  ttlMs = DEFAULT_TTL_MS,
  log = () => {},
} = {}) {
  // Late-bound wire: admissions relay through the brokered client once the
  // plugin composed it, so every admission passes the same view/deny gates
  // as any other wire call.
  let boundFetch = typeof fetchJSON === "function" ? fetchJSON : null;
  let boundClient = null;
  function wireFor() {
    if (boundFetch !== null) return boundFetch;
    if (boundClient !== null) {
      const fn = boundClient();
      if (fn && typeof fn.fetchJSON === "function") return fn.fetchJSON.bind(fn);
    }
    return null;
  }
  // The authority may arrive late (cordis lazy resolution); re-read per call.
  const resolveInputs = () => {
    const source = typeof authority === "function" ? authority() : authority;
    return source && typeof source.maintenanceScopeInputs === "function" ? source : null;
  };
  /** session id -> { permitId, expiresAt, scopeKey, purposes } */
  const cache = new Map();
  let disabled = false;

  function inputsFor(sessionId) {
    const source = resolveInputs();
    if (source === null || typeof sessionId !== "string" || sessionId === "") return null;
    let inputs;
    try {
      inputs = source.maintenanceScopeInputs(sessionId);
    } catch (error) {
      log("permit.inputs_error", { error: String(error) });
      return null;
    }
    if (!inputs || typeof inputs !== "object") return null;
    const subject = inputs.subject;
    if (typeof subject !== "string" || subject === "") return null;
    const sources = Array.isArray(inputs.sources)
      ? inputs.sources
          .filter(entry => entry && typeof entry.source_id === "string" && Number.isInteger(entry.generation) && entry.generation >= 1)
          .map(entry => ({ source_id: entry.source_id, generation: entry.generation }))
      : [];
    return {
      subject,
      allow_self: inputs.allow_self === true,
      peer_ids: Array.isArray(inputs.peer_ids) ? inputs.peer_ids.filter(id => typeof id === "string") : [],
      sources,
      policy_epoch: Number.isInteger(inputs.policy_epoch) ? inputs.policy_epoch : 0,
    };
  }

  function scopeKeyOf(inputs) {
    return JSON.stringify([inputs.subject, inputs.allow_self, [...inputs.peer_ids].sort()]);
  }

  function bindFetch(fetch) {
    boundFetch = typeof fetch === "function" ? fetch : boundFetch;
  }

  function attachBrokerClient(clientSource) {
    boundClient = typeof clientSource === "function" ? clientSource : null;
  }

  async function admit(inputs, purposes) {
    const wire = wireFor();
    if (wire === null) return { ok: false, status: 0 };
    const body = {
      subject: inputs.subject,
      purposes: [...purposes],
      allow_self: inputs.allow_self,
      peer_ids: inputs.peer_ids,
      sources: inputs.sources,
      policy_epoch: inputs.policy_epoch,
    };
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
   * Return a live permit id for one session and purpose family, or null when
   * the feature is off, the authority cannot describe the session, or the
   * admission failed. A cached permit is reused until near expiry or until
   * the scope tuple changes.
   */
  async function permitFor(sessionId, family) {
    const purposes = GATED_PURPOSES[family];
    if (!purposes || disabled) return null;
    const inputs = inputsFor(sessionId);
    if (inputs === null) return null;
    const scopeKey = `${scopeKeyOf(inputs)}|${family}`;
    const cached = cache.get(scopeKey);
    if (cached && cached.expiresAt > now() + 5_000) return cached.permitId;
    const admission = await admit(inputs, purposes);
    if (!admission.ok) {
      log("permit.admission_denied", { family, status: admission.status });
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
    cache.clear();
  }

  function disable() {
    disabled = true;
    cache.clear();
  }

  function stats() {
    return { cached: cache.size, disabled };
  }

  return { permitFor, dropAll, disable, stats, bindFetch, attachBrokerClient, _inputsFor: inputsFor };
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
  if (op === "commit" && method === "POST") return "commit";
  return null;
}
