/**
 * myfish canonical capture gate (R4 详案 W1.6). DSH-my-fish R4 fork delta.
 *
 * Canonical capture accepts ONLY (a) trusted real inbound user messages and
 * (b) assistant final texts confirmed `sent` by the single Outbox authority.
 * Drafts, failed/unknown sends, unconfirmed assistant turns, worker logs,
 * summaries, tool results and artifact bodies are never canonical. The same
 * source event / final text is captured once (stable capture key, bounded
 * dedup). Files contribute delivery metadata only — non-text payload parts are
 * dropped here, never forwarded for ingestion.
 *
 * The authority predicates arrive from the isolated R4 host (which binds the
 * QQ bridge's trusted inbound markers and the Outbox sent receipts); without
 * them the gate fails closed: nothing is canonical.
 */

const DEDUP_MAX = 4096;

/** Stable capture key: one source event contributes at most one canonical capture. */
export function captureKey(sessionId, event) {
  const id = event?.id ?? event?.data?.id ?? "";
  const type = typeof event?.type === "string" ? event.type : "unknown";
  return `${sessionId}::${type}::${id}`;
}

/** Bounded dedup set: old keys expire FIFO, but keys never "forget" a deny (see revocation). */
export function createCaptureDedup(limit = DEDUP_MAX) {
  const seen = new Set();
  const order = [];
  return {
    seen(key) {
      if (seen.has(key)) return true;
      seen.add(key);
      order.push(key);
      while (order.length > limit) {
        const oldest = order.shift();
        seen.delete(oldest);
      }
      return false;
    },
    forget(key) {
      seen.delete(key);
    },
    size: () => seen.size,
  };
}

/**
 * Shape gate for one candidate capture. `authority` may provide:
 *   - `isTrustedInbound(event)` — the bridge/router bound this user message as real inbound;
 *   - `isConfirmedSent(event)` — the Outbox holds a durable `sent` receipt for this final text.
 * A payload whose parts include non-text blocks (files/images) is reduced to its
 * text + delivery metadata; the bodies never travel to the provider.
 */
export function isCanonicalCapture(event, authority = {}) {
  if (!event || typeof event !== "object") return false;
  const data = event.data;
  if (!data || typeof data !== "object") return false;
  const role = data.role;
  const kind = data.source?.kind;
  if (role === "user") {
    // Synthetic/producer-owned context (time-context, plugin blocks, tool output) is never inbound.
    if (typeof kind === "string" && kind !== "user") return false;
    return authority.isTrustedInbound?.(event) === true;
  }
  if (role === "assistant") {
    // Assistant text is canonical ONLY with a durable sent receipt bound to this exact message.
    return authority.isConfirmedSent?.(event) === true;
  }
  return false;
}

/** Reduces a canonical payload to text parts; everything else becomes delivery metadata only. */
export function reduceToDeliveryMetadata(payload) {
  if (!payload || typeof payload !== "object") return payload;
  const parts = Array.isArray(payload.parts) ? payload.parts : undefined;
  if (parts === undefined) return payload;
  const textParts = parts.filter((part) => part?.type === "text" && typeof part.text === "string");
  const droppedKinds = parts.filter((part) => part?.type !== "text").map((part) => String(part?.type ?? "unknown"));
  const reduced = { ...payload, parts: textParts };
  if (droppedKinds.length > 0) {
    // Delivery metadata: the KINDS only, never the bodies, never hashes of the bodies.
    reduced.delivery_metadata = { non_text_part_kinds: droppedKinds };
  }
  return reduced;
}
