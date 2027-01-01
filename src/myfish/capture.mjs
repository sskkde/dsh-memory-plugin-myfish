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

import { chmodSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

const DEDUP_MAX = 4096;
const DEDUP_FILE_NAME = "myfish-capture-dedup.json";
const STATE_DIR_MODE = 0o700;
const STATE_FILE_MODE = 0o600;

/**
 * The DSH message id of one session event. User messages carry it on `data`; assistant messages carry the message
 * itself on `data.message`, so the id lives one level deeper. A missing id must never collapse two messages into one
 * dedup key.
 */
export function captureEventId(event) {
  const data = event?.data;
  return String(data?.message?.id ?? data?.id ?? event?.id ?? "");
}

/**
 * The canonical event type used in the capture key. Assistant/user messages carry a stable type derived from the
 * role so the live capture and the deferred replay (which reconstructs a minimal assistant event) always agree;
 * other events keep their own non-empty type. A missing type fails closed (empty), never "unknown".
 */
export function captureEventType(event) {
  const role = event?.data?.message?.role ?? event?.data?.role;
  if (role === "assistant") return "assistant/message";
  if (role === "user") return "user/message";
  return typeof event?.type === "string" && event.type !== "" ? event.type : "";
}

/**
 * The ONE canonical dedup key for live capture and deferred replay: `${sessionId}::${eventType}::${messageId}`.
 * Every component must be a non-empty stable identifier; a missing/`unknown` component returns null so callers
 * fail closed instead of sharing an empty-prefix collision key.
 */
export function canonicalCaptureKey(input = {}) {
  const { sessionId, eventType, messageId } = input ?? {};
  const stable = (value) => typeof value === "string" && value.trim() !== "" && value !== "unknown";
  if (!stable(sessionId) || !stable(eventType) || !stable(messageId)) return null;
  return `${sessionId}::${eventType}::${messageId}`;
}

/**
 * The durable dedup file sits in the plugin state directory next to the pending queue (`OPENVIKING_PENDING_DIR`
 * sibling `state/`), so queue and capture-idempotency state survive the same restart.
 */
export function captureDedupPath(env = process.env) {
  const pendingDir = typeof env?.OPENVIKING_PENDING_DIR === "string" && env.OPENVIKING_PENDING_DIR !== ""
    ? env.OPENVIKING_PENDING_DIR
    : join(homedir(), ".openviking", "pending");
  return join(dirname(pendingDir), "state", DEDUP_FILE_NAME);
}

/**
 * Bounded dedup set: old keys expire FIFO, but keys never "forget" a deny (see revocation).
 * With `persistPath` the FIFO is loaded at startup and written atomically (tmp+rename, 0o600) after every change,
 * so a restart cannot re-capture an event that was already stored.
 */
export function createCaptureDedup(options = {}) {
  const { limit = DEDUP_MAX, persistPath = null } = typeof options === "number" ? { limit: options } : (options ?? {});
  const max = Number.isSafeInteger(limit) && limit > 0 ? limit : DEDUP_MAX;
  const path = typeof persistPath === "string" && persistPath !== "" ? persistPath : null;
  const seen = new Set();
  const order = [];
  if (path !== null) {
    try {
      const raw = JSON.parse(readFileSync(path, "utf8"));
      const keys = Array.isArray(raw) ? raw : (Array.isArray(raw?.keys) ? raw.keys : []);
      for (const key of keys) {
        if (typeof key !== "string" || key === "" || seen.has(key)) continue;
        seen.add(key);
        order.push(key);
      }
      while (order.length > max) seen.delete(order.shift());
    } catch {
      // A missing or unreadable dedup file starts empty: the gate never blocks capture on diagnostic state.
    }
  }
  const persist = () => {
    if (path === null) return;
    const tmp = `${path}.${process.pid}.${Date.now()}.tmp`;
    try {
      mkdirSync(dirname(path), { recursive: true, mode: STATE_DIR_MODE });
      writeFileSync(tmp, JSON.stringify(order), { encoding: "utf8", mode: STATE_FILE_MODE });
      chmodSync(tmp, STATE_FILE_MODE);
      renameSync(tmp, path);
    } catch {
      try { unlinkSync(tmp); } catch { /* best effort */ }
    }
  };
  return {
    seen(key) {
      if (typeof key !== "string" || key === "") return false;
      if (seen.has(key)) return true;
      seen.add(key);
      order.push(key);
      while (order.length > max) {
        seen.delete(order.shift());
      }
      persist();
      return false;
    },
    forget(key) {
      if (!seen.delete(key)) return;
      const index = order.indexOf(key);
      if (index !== -1) order.splice(index, 1);
      persist();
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
