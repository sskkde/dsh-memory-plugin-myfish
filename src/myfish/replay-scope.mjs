/**
 * DSH-my-fish R4 fork delta: replay-time authorization for queued writes.
 *
 * A pending entry is replayable only when its ORIGINAL DSH Session still has the
 * same scoped authority now. This is fail-closed: entries with no provenance
 * (legacy queues), a provenance that does not match the OV session id, an
 * unregistered/revoked Session, or a Session whose audience changed since
 * capture are held in the queue (never sent, never retry-burned).
 *
 * Pure module: no host packages, so the gate is unit-testable in the isolated
 * environment; runtime.mjs wires it to hooks and the live state map.
 */
import { memoryPolicyFor, normalizeMemoryScope } from "./memory-scope.mjs";

/**
 * @param {object} entry pending queue entry
 * @param {object} deps
 * @param {(dshSessionId: string) => object|null} deps.resolveMemoryScope trusted current scope
 * @param {(dshSessionId: string) => string} deps.deriveSessionId OV session id derivation
 * @returns {{ allow: boolean, reason?: string, payload?: object }}
 */
export function authorizePendingReplay(entry, { resolveMemoryScope, deriveSessionId }) {
  // Provenance is mandatory: a partial entry (scope snapshot but no Session id)
  // cannot prove which audience queued it, so it is held like a legacy entry.
  const dshSessionId = typeof entry?.dshSessionId === "string" && entry.dshSessionId
    ? entry.dshSessionId
    : null;
  if (!dshSessionId) return { allow: false, reason: "missing_provenance" };
  if (deriveSessionId(dshSessionId) !== entry.sessionId) {
    return { allow: false, reason: "provenance_mismatch" };
  }
  const scope = normalizeMemoryScope(resolveMemoryScope(dshSessionId) ?? null);
  if (!scope || scope.kind !== "scoped") return { allow: false, reason: "scope_not_scoped" };
  if (!entry.memoryScope
    || JSON.stringify(normalizeMemoryScope(entry.memoryScope)) !== JSON.stringify(scope)) {
    return { allow: false, reason: "scope_changed_or_unknown" };
  }
  const payload = entry.type === "commitSession"
    ? { ...(entry.payload || {}), memory_policy: memoryPolicyFor(scope) }
    : entry.payload;
  return { allow: true, payload };
}
