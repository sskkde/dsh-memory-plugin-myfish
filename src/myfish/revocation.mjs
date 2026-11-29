/**
 * myfish revocation/restore gate (R4 详案 W2). DSH-my-fish R4 fork delta.
 *
 * Durable deny/tombstone FIRST: `persistDeny` writes the tombstone record
 * (atomic tmp+rename) before any cleanup or unblocking happens, and a failed
 * deny write keeps everything blocked (`ok:false` — never "已完成"). The
 * fork's authority is per-source generation only; it never signs a global
 * policy epoch (that stays with the SA Router) and never claims to be the OV
 * server's own tombstone authority — the two sides reconcile by forget_id.
 *
 * The pending queue is a local backup of unconfirmed writes: restore of any
 * backup first reads the latest tombstone/watermark, and replay is refused
 * while a denied source's captures could resurrect through it.
 */

import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { dequeue, listPending } from "../../shared/pending-queue.mjs";

const UNAVAILABLE = "REVOCATION_LEDGER_UNAVAILABLE";
const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
const isId = value => typeof value === "string" && value.length > 0;
const isGeneration = value => Number.isSafeInteger(value) && value >= 0;
const isTime = value => typeof value === "string" && Number.isFinite(Date.parse(value));
const dict = value => Object.assign(Object.create(null), value);

function validState(raw) {
  return raw?.schema_version === 1 && isRecord(raw.tombstones) && isRecord(raw.forgets)
    && (raw.restore_watermark === null || (isRecord(raw.restore_watermark) && isTime(raw.restore_watermark.at)))
    && Object.entries(raw.tombstones).every(([id, row]) => isId(id) && isRecord(row)
      && isGeneration(row.generation) && isTime(row.at) && (row.forget_id === null || isId(row.forget_id)))
    && Object.entries(raw.forgets).every(([id, row]) => isId(id) && isRecord(row) && row.forget_id === id
      && Array.isArray(row.source_ids) && row.source_ids.length > 0 && row.source_ids.every(isId)
      && isGeneration(row.generation) && isTime(row.deny_persisted_at) && isRecord(row.stages));
}

export function createRevocationLedger(stateDir, options = {}) {
  const path = join(stateDir, "myfish-revocation.json");
  const now = options.now ?? (() => new Date().toISOString());
  let state = { schema_version: 1, tombstones: dict(), restore_watermark: null, forgets: dict() };
  let hydrated = false;
  let unhealthy = false;

  const hydrate = () => {
    if (!hydrated) {
      try {
        const raw = JSON.parse(readFileSync(path, "utf8"));
        if (!validState(raw)) unhealthy = true;
        else state = { ...raw, tombstones: dict(raw.tombstones), forgets: dict(raw.forgets) };
      } catch (error) {
        // A genuinely new namespace starts empty. Corruption, wrong schema and other read errors
        // are not an empty deny set. Keep the original bytes and refuse until a trusted recovery/restart.
        if (error?.code !== "ENOENT") unhealthy = true;
      }
      hydrated = true;
    }
    return !unhealthy;
  };

  const persist = () => {
    mkdirSync(dirname(path), { recursive: true });
    const tmp = `${path}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    renameSync(tmp, path);
  };

  const record = () => {
    if (!hydrate()) throw new Error(UNAVAILABLE);
    return state;
  };

  const persistSafely = () => {
    try {
      persist();
    } catch (error) {
      // A process that failed to commit its latest authority cannot continue granting memory access.
      unhealthy = true;
      throw error;
    }
  };

  return {
    /** Deny-first durable write: tombstones land on disk BEFORE any consumer is unblocked. */
    persistDeny(sourceIds, generation, forgetId) {
      if (!Array.isArray(sourceIds) || sourceIds.length === 0 || !sourceIds.every(isId) || !isGeneration(generation)
        || (forgetId !== undefined && !isId(forgetId))) {
        return { ok: false, code: "DENY_REQUEST_INVALID" };
      }
      try {
        record();
        const at = now();
        if (!isTime(at)) return { ok: false, code: "DENY_REQUEST_INVALID" };
        for (const id of sourceIds) {
          const known = state.tombstones[id];
          if (known === undefined || generation > known.generation) {
            state.tombstones[id] = { generation, at, forget_id: forgetId ?? null };
          }
        }
        if (forgetId !== undefined) {
          state.forgets[forgetId] = {
            forget_id: forgetId,
            source_ids: [...sourceIds],
            generation,
            deny_persisted_at: at,
            stages: { ledger: "done", pending_queue: "pending" },
          };
        }
        persistSafely();
        return { ok: true, tombstones: { ...state.tombstones }, forget: forgetId === undefined ? null : state.forgets[forgetId] };
      } catch (error) {
        // A failed durable deny leaves the caller blocked; nothing is "done".
        return { ok: false, code: "DENY_PERSIST_FAILED", error: String(error) };
      }
    },

    /** Provider-front deny check used by the broker's view gate. */
    blocked({ op, subject, body }) {
      if (op === "health" || op === "status") return null;
      if (!hydrate()) return { code: UNAVAILABLE };
      const current = state;
      // Writes (direct or replayed) carrying a denied source id stay blocked; the tombstone is the authority.
      if (op === "capture.write" || op === "commit") {
        const haystack = typeof body === "string" && body.length > 0 ? `${body}\n${subject ?? ""}` : String(subject ?? "");
        for (const [id, tombstone] of Object.entries(current.tombstones)) {
          if (haystack.includes(id)) return { source_id: id, generation: tombstone.generation };
        }
        return null;
      }
      // Session lifecycle ops for a fully-denied session subject stay blocked.
      if ((op === "session.ensure" || op === "session.metadata") && typeof subject === "string") {
        for (const [id, tombstone] of Object.entries(current.tombstones)) {
          if (subject.includes(id)) return { source_id: id, generation: tombstone.generation };
        }
      }
      return null;
    },

    /** Marks the pending-queue stage of a forget done (after its purge ran). */
    markForgetStage(forgetId, stage, value) {
      if (!hydrate()) return { ok: false, code: UNAVAILABLE };
      const forget = state.forgets[forgetId];
      if (forget === undefined) return { ok: false, code: "FORGET_UNKNOWN" };
      try {
        forget.stages = { ...forget.stages, [stage]: value };
        persistSafely();
        return { ok: true, stages: { ...forget.stages } };
      } catch {
        return { ok: false, code: UNAVAILABLE };
      }
    },

    forget(forgetId) {
      return record().forgets[forgetId] ?? null;
    },

    /**
     * Purges pending-queue entries whose payloads cite denied sources (derived
     * cleanup, idempotent; a failure leaves the stage pending, never "done").
     */
    async purgePendingForDenied(shouldDenyPayload) {
      if (!hydrate()) return { ok: false, code: UNAVAILABLE };
      const pending = await listPending();
      const purged = [];
      for (const item of pending) {
        if (shouldDenyPayload(item.entry) === true) {
          // dequeue returns a plain boolean (true = unlinked).
          const removed = await dequeue(item.filename);
          if (removed === true) purged.push(item.filename);
        }
      }
      return { ok: true, purged };
    },

    /**
     * Restore gate: any backup/pending replay first checks the latest
     * tombstones. A payload citing a denied source never replays; the
     * watermark records how far confirmed restore checks have reached.
     */
    allowRestore(entry) {
      return hydrate() && isRecord(entry) && shouldDenyPayloadFor(entry, state.tombstones) === false;
    },

    advanceRestoreWatermark(at) {
      if (!hydrate()) return { ok: false, code: UNAVAILABLE };
      const instant = at ?? now();
      if (!isTime(instant)) return { ok: false, code: "RESTORE_WATERMARK_INVALID" };
      if (state.restore_watermark !== null && Date.parse(instant) < Date.parse(state.restore_watermark.at)) {
        return { ok: false, code: "RESTORE_WATERMARK_STALE" };
      }
      try {
        state.restore_watermark = { at: instant };
        persistSafely();
        return { ok: true, watermark: { ...state.restore_watermark } };
      } catch {
        return { ok: false, code: UNAVAILABLE };
      }
    },

    snapshot() {
      const current = record();
      return JSON.parse(JSON.stringify({ tombstones: current.tombstones, restore_watermark: current.restore_watermark, forgets: current.forgets }));
    },
  };
}

function shouldDenyPayloadFor(entry, tombstones) {
  if (!entry || typeof entry !== "object") return false;
  const serialized = JSON.stringify(entry);
  for (const id of Object.keys(tombstones)) {
    if (serialized.includes(id)) return true;
  }
  return false;
}
