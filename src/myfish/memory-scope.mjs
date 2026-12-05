/**
 * DSH-my-fish: the closed self/peer memory scope handed by the SA authority.
 *
 * The scope is a trust decision made before an Agent opens; the plugin only
 * normalizes it into an exact target (never widens it) and turns it into the
 * OV session memory policy. A malformed/non-scoped value fails closed to
 * `none`, so a broken authority cannot fall back to the workspace/self view.
 */

const PEER_ID_RE = /^[A-Za-z0-9_.@-]{1,128}$/u;

/** Group extraction types: `cases` is peer-disabled in OV and would otherwise
 * fall back to self or an empty target. */
export const GROUP_MEMORY_TYPES = Object.freeze([
  "profile", "preferences", "entities", "events", "experiences", "trajectories",
]);

export function normalizeMemoryScope(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (raw.kind === "none") return Object.freeze({ kind: "none" });
  if (raw.kind !== "scoped" || typeof raw.allow_self !== "boolean" || !Array.isArray(raw.peer_ids)) {
    return Object.freeze({ kind: "none" });
  }
  if (raw.peer_ids.some(peerId => typeof peerId !== "string" || !PEER_ID_RE.test(peerId))) {
    return Object.freeze({ kind: "none" });
  }
  if (!raw.allow_self && raw.peer_ids.length === 0) return Object.freeze({ kind: "none" });
  const allowRead = raw.allow_read === undefined ? true : raw.allow_read;
  const allowCapture = raw.allow_capture === undefined ? true : raw.allow_capture;
  if (typeof allowRead !== "boolean" || typeof allowCapture !== "boolean") {
    return Object.freeze({ kind: "none" });
  }
  if (!allowRead && !allowCapture) return Object.freeze({ kind: "none" });
  return Object.freeze({
    kind: "scoped",
    allow_self: raw.allow_self,
    peer_ids: Object.freeze([...raw.peer_ids]),
    allow_read: allowRead,
    allow_capture: allowCapture,
  });
}

export function memoryPolicyFor(scope) {
  if (scope?.kind !== "scoped") return null;
  if (scope.allow_self) {
    return { self: { enabled: true }, peer: { enabled: false } };
  }
  return {
    self: { enabled: false },
    peer: { enabled: true },
    memory_types: [...GROUP_MEMORY_TYPES],
  };
}

/**
 * Resolve one Session's scope. The SA's Executor preset never gets memory,
 * even if the authority has not registered that Session yet.
 */
export function sessionMemoryScope(session, resolve) {
  if (session?.header?.origin === "subagent") {
    return Object.freeze({ kind: "none" });
  }
  if (session?.header?.agentPreset === "dsh-superagent-worker") {
    return Object.freeze({ kind: "none" });
  }
  const sessionId = typeof session?.id === "string" ? session.id : "";
  return normalizeMemoryScope(resolve?.(sessionId) ?? null);
}

/**
 * Effective scope for one Session in this deployment. With myfish active the
 * plugin must not fall back to the upstream actor/self view: a Session that
 * never registered authority (or lost it before the first snapshot) is a
 * fail-closed `none`. Without myfish the plugin keeps its original upstream
 * behaviour, where an unregistered Session has no memory scope at all.
 */
export function effectiveMemoryScope(session, resolve, myfishActive) {
  const scope = sessionMemoryScope(session, resolve);
  if (scope === null && myfishActive === true) return Object.freeze({ kind: "none" });
  return scope;
}

/**
 * Refresh a previously scoped session. A disappeared authority is a fail-closed
 * revocation, not a signal to fall back to the upstream workspace peer.
 */
export function refreshedMemoryScope(previous, raw) {
  if (raw === undefined || raw === null) {
    return previous === null || previous === undefined
      ? null
      : Object.freeze({ kind: "none" });
  }
  return normalizeMemoryScope(raw);
}

/** Refresh wrapper: with myfish active a still-null scope means "unregistered", i.e. disabled. */
export function refreshedEffectiveScope(previous, raw, myfishActive) {
  const next = refreshedMemoryScope(previous, raw);
  if (next === null && myfishActive === true) return Object.freeze({ kind: "none" });
  return next;
}
