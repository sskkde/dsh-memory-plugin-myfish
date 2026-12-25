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

/**
 * The DSH message id of one session event. User messages carry it on `data`; assistant messages carry the message
 * itself on `data.message`, so the id lives one level deeper. A missing id must never collapse two messages into one
 * dedup key.
 */
export function captureEventId(event) {
  const data = event?.data;
  return String(data?.message?.id ?? data?.id ?? event?.id ?? "");
}

/** Stable capture key: one source event contributes at most one canonical capture. */
export function captureKey(sessionId, event) {
  const id = captureEventId(event);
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

/**
 * Replaces a captured payload's text with the authority's verbatim inbound text. The Router prompt wrapper (role
 * instruction, sender id) never becomes memory: only the real user text plus the delivered metadata is stored.
 * Returns null when the authority supplied no canonical text, so the caller keeps its own payload.
 */
export function canonicalCapturePayload(payload, canonical) {
  if (!canonical || typeof canonical !== "object" || typeof canonical.text !== "string" || canonical.text === "") return null;
  const next = { ...(payload && typeof payload === "object" ? payload : {}), role: "user", parts: [{ type: "text", text: canonical.text }] };
  delete next.content;
  return next;
}

/**
 * Replaces a captured assistant payload with the authority's canonical sent text (multi-bubble tool loop, docs #32).
 * A tool-only assistant final carries no text of its own, so the authority's aggregate of the bubbles that were
 * actually delivered is the only body that may be stored. Returns null when the authority supplied no non-empty text,
 * letting the caller keep a legacy single-bubble payload (when it has its own text) or refuse an empty write.
 */
export function canonicalSentPayload(payload, canonical) {
  if (!canonical || typeof canonical !== "object" || typeof canonical.text !== "string" || canonical.text === "") return null;
  const next = { ...(payload && typeof payload === "object" ? payload : {}), role: "assistant", parts: [{ type: "text", text: canonical.text }] };
  delete next.content;
  return next;
}

/**
 * Classifies one session event for the broker gate:
 *   - `inbound`  — a real user input with a live canonical inbound binding (capture now);
 *   - `sent`     — an assistant final whose Outbox intent is durably `sent` (capture now);
 *   - `pending`  — an assistant final bound to an intent whose receipt is not `sent` yet; the runtime may defer it
 *                  to the pending queue and re-check on replay, never write it before confirmation;
 *   - `denied`   — everything else (drafts, worker logs, synthetic, unbound messages).
 * The authority supplies the facts; this function only applies the closed shape and the tri-state rule.
 */
export function classifyCapture(event, authority = {}, context = {}) {
  if (!event || typeof event !== "object") return "denied";
  const data = event.data;
  if (!data || typeof data !== "object") return "denied";
  // Assistant events nest the message under `data.message`; user events carry it on `data`.
  const role = data?.message?.role ?? data.role;
  if (role === "assistant") {
    if (typeof authority.sentDecision === "function") {
      const decision = authority.sentDecision(event, context);
      if (decision === "sent" || decision === "pending") return decision;
      return "denied";
    }
    return authority.isConfirmedSent?.(event) === true ? "sent" : "denied";
  }
  return isCanonicalCapture(event, authority) ? "inbound" : "denied";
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

/** Attach a trusted stable member id as content attribution; never a peer/authorization value. */
export function withMemberId(payload, memberId) {
  if (!payload || typeof payload !== "object" || payload.role !== "user") return payload;
  if (typeof memberId !== "string" || !/^[A-Za-z0-9_.@-]{1,128}$/u.test(memberId)) return payload;
  return { ...payload, member_id: memberId };
}
