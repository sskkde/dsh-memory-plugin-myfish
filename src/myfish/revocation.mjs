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

export function createRevocationLedger(stateDir, options = {}) {
  const path = join(stateDir, "myfish-revocation.json");
  const now = options.now ?? (() => new Date().toISOString());
  let state = { schema_version: 1, tombstones: {}, restore_watermark: null, forgets: {} };
  let hydrated = false;

  const hydrate = () => {
    if (hydrated) return;
    try {
      const raw = JSON.parse(readFileSync(path, "utf8"));
      if (raw?.schema_version === 1 && typeof raw.tombstones === "object") state = raw;
    } catch {
      /* first write creates the record */
    }
    hydrated = true;
  };

  const persist = () => {
    mkdirSync(dirname(path), { recursive: true });
    const tmp = `${path}.${process.pid}.${Date.now()}.tmp`;
    writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    renameSync(tmp, path);
  };

  const record = () => {
    hydrate();
    return state;
  };

  return {
    /** Deny-first durable write: tombstones land on disk BEFORE any consumer is unblocked. */
    persistDeny(sourceIds, generation, forgetId) {
      if (!Array.isArray(sourceIds) || sourceIds.length === 0 || !Number.isSafeInteger(generation) || generation < 0) {
        return { ok: false, code: "DENY_REQUEST_INVALID" };
      }
      try {
        record();
        const at = now();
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
        persist();
        return { ok: true, tombstones: { ...state.tombstones }, forget: forgetId === undefined ? null : state.forgets[forgetId] };
      } catch (error) {
        // A failed durable deny leaves the caller blocked; nothing is "done".
        return { ok: false, code: "DENY_PERSIST_FAILED", error: String(error) };
      }
    },

    /** Provider-front deny check used by the broker's view gate. */
    blocked({ op, subject, body }) {
      const current = record();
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
      record();
      const forget = state.forgets[forgetId];
      if (forget === undefined) return { ok: false, code: "FORGET_UNKNOWN" };
      forget.stages[stage] = value;
      persist();
      return { ok: true, stages: { ...forget.stages } };
    },

    forget(forgetId) {
      return record().forgets[forgetId] ?? null;
    },

    /**
     * Purges pending-queue entries whose payloads cite denied sources (derived
     * cleanup, idempotent; a failure leaves the stage pending, never "done").
     */
    async purgePendingForDenied(shouldDenyPayload) {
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
      const current = record();
      return shouldDenyPayloadFor(entry, current.tombstones) === false;
    },

    advanceRestoreWatermark(at) {
      record();
      state.restore_watermark = { at: at ?? now() };
      persist();
      return { ok: true, watermark: { ...state.restore_watermark } };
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
