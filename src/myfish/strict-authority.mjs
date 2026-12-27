/**
 * R4/R5 strict v2 authority glue for the memory plugin.
 *
 * This module owns the plugin-side half of the v2 contract:
 *
 * - The deployment supplies an explicit, local `authoritySubjectBinding`.
 *   Static mode pairs an `ownerId` from the SA authority with an opaque OV
 *   `subject`; dynamic mode supplies only the opaque `subject` and resolves the
 *   current owner from the controlled `authority().currentOwner()` on every
 *   sync/admission. Neither form is ever read from the environment, a request
 *   body, the model or the MyFish UI, and the QQ owner id is never sent to
 *   OpenViking.
 * - Before any strict admission the plugin must see
 *   `GET /api/v1/myfish/authority/status` answer `protocol_version: 2`,
 *   `healthy: true` and an integer `policy_epoch`. The server epoch is used in
 *   admittances; it is never written back to the SA authority.
 * - Only records owned by the locally explicit (static) or dynamically
 *   resolved (dynamic) binding owner are relayed. If the list also contains a
 *   structurally valid record for a different owner, the bound owner's own
 *   reductions are still relayed, but this alias issues NO new v2 permit
 *   (cached or fresh): a rebound alias could otherwise carry old same-group
 *   data. Fresh-subject migration is a separate isolated run, not a guessed
 *   flag here.
 * - SA withdrawals are replayed first: `maintenanceWithdrawals()` returns the
 *   durable list (or null when unknown). Each record owned by the bound owner
 *   is posted to `POST /api/v1/myfish/authority/withdraw` with
 *   `{subject, scope, sources}` (no owner id) and only a strictly validated
 *   receipt marks it synced. `applied` is a boolean; `false` is the legal
 *   idempotent replay receipt. The post-write status must exactly match the
 *   receipt's epoch/watermark, and neither may move backwards within one
 *   authority instance. Failure disables new strict permits and stays
 *   retryable from the bounded drainer.
 * - Raw source ids embed QQ owner/event ids. The strict-v2 wire never carries
 *   them: admission and withdrawal both use `mf:v2:` + sha256(raw id). This
 *   is wire isolation, not an authorization claim; a legacy scope recorded
 *   with raw ids may be refused by the server's v2 migration check.
 * - Static relay is reduction-only and does not need a live owner: a revoked
 *   owner blocks new admittances but must not stop the pending withdrawals
 *   from being relayed. Dynamic mode needs the live owner to attribute the
 *   records and fails closed (no relay, no permit) while the owner is unbound.
 *   Nothing here deletes data or clears a scope fence.
 *
 * Acks are in-memory only. They are discarded on any error, on a changed
 * server fingerprint (optional `authority_instance_id` + epoch/watermark),
 * and on process restart, so a rebuilt or rolled-back server is replayed
 * rather than trusted from a cache. The volatile `revision` counter is
 * deliberately ignored: every successful admission bumps it server-side, so
 * including it would invalidate the permit that admission just produced.
 * Withdraw receipts carry a boolean `applied`; `false` is the legal idempotent
 * replay receipt, not a failure.
 */

import { mapV2SourceId } from "./v2-source-id.mjs";

const PROTOCOL_VERSION = 2;
const MAX_SUBJECT = 128;
const MAX_OWNER = 256;
const MAX_SOURCE_ID = 256;
const MAX_SOURCES = 512;
const MAX_PEERS = 64;

const isBoundedId = (value, maximum) => typeof value === "string"
  && value.length > 0 && value.length <= maximum && !value.includes("\0");

const isInteger = value => Number.isSafeInteger(value) && value >= 0;

/**
 * Validate the deployer-supplied binding. It is the ONLY source of the
 * owner/subject mapping: no fallback inference is allowed.
 */
export function normalizeSubjectBinding(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const ownerId = typeof raw.ownerId === "string" ? raw.ownerId.trim() : "";
  const subject = typeof raw.subject === "string" ? raw.subject.trim() : "";
  if (!isBoundedId(ownerId, MAX_OWNER) || !isBoundedId(subject, MAX_SUBJECT)) return null;
  // Structural guard against leaking a QQ numeric id into OV: the subject has
  // to be an explicit opaque deployer value, never a bare QQ number.
  if (/^\d+$/u.test(subject)) return null;
  return Object.freeze({ ownerId, subject });
}

/**
 * Validate a dynamic subject-only binding. The opaque OV subject is still an
 * explicit deployment value; `ownerId` must be omitted (or empty) because the
 * live owner is resolved from the controlled SA authority per operation. This
 * constructor never infers anything from the environment, a request body or
 * model output.
 */
export function normalizeDynamicSubjectBinding(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const rawOwnerId = raw.ownerId;
  if (rawOwnerId !== undefined) {
    // Only an omitted or empty owner may fall back to dynamic resolution. Any
    // explicit owner value belongs to the static binding shape instead.
    if (typeof rawOwnerId !== "string" || rawOwnerId.trim() !== "") return null;
  }
  const subject = typeof raw.subject === "string" ? raw.subject.trim() : "";
  if (!isBoundedId(subject, MAX_SUBJECT) || /^\d+$/u.test(subject)) return null;
  return Object.freeze({ mode: "dynamic", subject });
}

function normalizeScope(raw) {
  // Only an explicit null means owner-wide; an omitted scope is malformed and
  // must not be widened into one.
  if (raw === null) return { ok: true, value: null };
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ok: false };
  if (typeof raw.allow_self !== "boolean" || !Array.isArray(raw.peer_ids)) return { ok: false };
  if (raw.peer_ids.length > MAX_PEERS || raw.peer_ids.some(peer => !isBoundedId(peer, 128))) return { ok: false };
  const peerIds = [...new Set(raw.peer_ids)].sort();
  if (!raw.allow_self && peerIds.length === 0) return { ok: false };
  return { ok: true, value: { allow_self: raw.allow_self, peer_ids: peerIds } };
}

function normalizeSources(raw, { allowEmpty = false } = {}) {
  if (!Array.isArray(raw) || raw.length > MAX_SOURCES) return null;
  if (raw.length === 0) return allowEmpty ? [] : null;
  const bySource = new Map();
  for (const entry of raw) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) return null;
    const sourceId = entry.source_id;
    const generation = entry.generation;
    if (!isBoundedId(sourceId, MAX_SOURCE_ID) || !Number.isSafeInteger(generation) || generation < 1) return null;
    if (bySource.has(sourceId)) return null;
    bySource.set(sourceId, generation);
  }
  return [...bySource.entries()]
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
    .map(([source_id, generation]) => ({ source_id, generation }));
}

function stableKey(value) {
  return JSON.stringify(value);
}

function normalizeWithdrawal(raw, ownerId) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { kind: "invalid" };
  // An unattributable record is malformed, not "someone else's": ignoring it
  // could drop a withdrawal that belongs to the bound owner.
  if (typeof raw.ownerId !== "string" || raw.ownerId === "") return { kind: "invalid" };
  // A foreign record still has to be structurally valid before it can be
  // treated as a legitimate other-owner fact; malformed data must fail the
  // whole relay instead of being silently skipped.
  const scope = normalizeScope(raw.scope);
  if (!scope.ok) return { kind: "invalid" };
  // A proven non-null scope may be withdrawn without registered capture
  // sources; a null scope freezes the whole subject and needs evidence.
  const sources = normalizeSources(raw.sources, { allowEmpty: scope.value !== null });
  if (sources === null) return { kind: "invalid" };
  if (raw.ownerId !== ownerId) return { kind: "other" };
  return { kind: "ours", value: { ownerId, scope: scope.value, sources } };
}

function receiptOf(response) {
  if (!response || response.ok !== true) return { ok: false, retryable: true, code: "WITHDRAW_HTTP" };
  const withdrawal = response.result?.withdrawal;
  if (!withdrawal || typeof withdrawal !== "object") {
    return { ok: false, retryable: true, code: "WITHDRAW_MALFORMED" };
  }
  // The server's idempotent replay is a success: `applied: true` means this
  // call changed the fence, `false` means it was already covered.
  if (!isInteger(withdrawal.epoch) || !isInteger(withdrawal.restore_watermark)
    || typeof withdrawal.applied !== "boolean") {
    return { ok: false, retryable: true, code: "WITHDRAW_MALFORMED" };
  }
  return {
    ok: true,
    epoch: withdrawal.epoch,
    restore_watermark: withdrawal.restore_watermark,
    applied: withdrawal.applied,
  };
}

/**
 * @param {object} options
 * @param {() => object|null} options.authority live SA authority resolver
 * @param {{ownerId: string, subject: string}|{mode: "dynamic", subject: string}} options.binding validated binding
 * @param {() => string|null} options.verifiedSubject the OV wire identity the plugin will actually send
 * @param {() => object|null} [options.client] late-bound brokered client
 * @param {() => number} [options.now]
 * @param {(stage: string, data?: object) => void} [options.log]
 */
export function createStrictAuthority({
  authority,
  binding,
  verifiedSubject,
  now = () => Date.now(),
  log = () => {},
} = {}) {
  let clientSource = null;
  let invalidateHook = null;
  let ready = false;
  let generation = 0;
  let epoch = null;
  let restoreWatermark = null;
  let instanceId = null;
  let fingerprint = "";
  let syncInFlight = null;
  let lastCode = null;
  let foreignOwnerPresent = false;
  /** withdrawal key -> server fingerprint it was relayed under */
  const acked = new Map();

  const resolveAuthority = () => {
    try {
      const source = typeof authority === "function" ? authority() : authority;
      return source ?? null;
    } catch {
      return null;
    }
  };
  const resolveVerified = () => {
    try {
      const subject = typeof verifiedSubject === "function" ? verifiedSubject() : verifiedSubject;
      return typeof subject === "string" && subject !== "" ? subject : null;
    } catch {
      return null;
    }
  };
  const wire = () => {
    if (clientSource === null) return null;
    try {
      const client = clientSource();
      return client && typeof client.fetchJSON === "function" ? client.fetchJSON.bind(client) : null;
    } catch {
      return null;
    }
  };
  const subjectMatches = () => binding !== null && binding !== undefined
    && resolveVerified() === binding.subject;
  const isDynamicBinding = () => binding !== null && binding !== undefined
    && binding.mode === "dynamic";
  const notify = (reason) => {
    if (typeof invalidateHook !== "function") return;
    try { invalidateHook(reason); } catch { /* invalidation is best effort */ }
  };
  const bump = (reason) => {
    generation += 1;
    notify(reason);
  };
  /**
   * Apply one validated v2 status answer. A changed `authority_instance_id`
   * is a new authority runtime: its epoch/watermark may legitimately restart
   * lower, so state is reset rather than rejected. Within one instance the
   * epoch/watermark never move backwards; a lower value is a regression and
   * refuses the permit. `revision` is intentionally not part of this state.
   */
  const applyStatus = (status) => {
    const instanceChanged = status.instanceId !== instanceId;
    if (instanceChanged) {
      instanceId = status.instanceId;
      epoch = status.epoch;
      restoreWatermark = status.restoreWatermark;
      acked.clear();
      fingerprint = status.fingerprint;
      bump("authority_instance_changed");
      return { ok: true };
    }
    if (epoch !== null && status.epoch < epoch) {
      return { ok: false, code: "STATUS_EPOCH_REGRESSION" };
    }
    if (restoreWatermark !== null && status.restoreWatermark < restoreWatermark) {
      return { ok: false, code: "STATUS_WATERMARK_REGRESSION" };
    }
    if (status.fingerprint !== fingerprint) {
      acked.clear();
      fingerprint = status.fingerprint;
      bump("server_changed");
    }
    epoch = status.epoch;
    restoreWatermark = status.restoreWatermark;
    return { ok: true };
  };
  /**
   * Refuse new permits without discarding relay acks. Used when the list
   * proves a valid withdrawal for a different owner: the bound owner's own
   * reductions may still be relayed, but no v2 permit (cached or new) may be
   * issued from this alias.
   */
  const blockPermits = (code, { retryable = true } = {}) => {
    ready = false;
    lastCode = code;
    bump(code);
    log("strict.blocked", { code, retryable });
    return { ok: false, code, retryable };
  };

  const deny = (code, { retryable = true } = {}) => {
    ready = false;
    lastCode = code;
    acked.clear();
    fingerprint = "";
    bump(code);
    log("strict.rejected", { code, retryable });
    return { ok: false, code, retryable };
  };

  /**
   * Resolve the live SA owner for this operation. Static mode keeps the
   * explicit binding owner as the only authority. Dynamic mode trusts only the
   * controlled `currentOwner()` answer and, when `expectedOwnerId` is given,
   * requires it to still equal the owner captured at the start of the
   * operation (a rebind mid-flight must not be admitted under the old state).
   */
  function ownerState(expectedOwnerId = null) {
    const source = resolveAuthority();
    if (source === null || typeof source.currentOwner !== "function") return { ok: false, code: "OWNER_UNAVAILABLE" };
    let owner;
    try { owner = source.currentOwner(); } catch { return { ok: false, code: "OWNER_UNAVAILABLE" }; }
    if (!owner || owner.ok !== true || !isBoundedId(owner.owner_id, MAX_OWNER)) {
      return { ok: false, code: "OWNER_UNAVAILABLE" };
    }
    if (isDynamicBinding()) {
      if (expectedOwnerId !== null && expectedOwnerId !== undefined && owner.owner_id !== expectedOwnerId) {
        return { ok: false, code: "OWNER_MISMATCH" };
      }
      return { ok: true, ownerId: owner.owner_id };
    }
    if (owner.owner_id !== binding.ownerId) return { ok: false, code: "OWNER_MISMATCH" };
    return { ok: true, ownerId: owner.owner_id };
  }

  async function readStatus() {
    const fetchJSON = wire();
    if (fetchJSON === null) return { ok: false, code: "STATUS_UNAVAILABLE" };
    let response;
    try {
      response = await fetchJSON("/api/v1/myfish/authority/status", { method: "GET" });
    } catch {
      return { ok: false, code: "STATUS_UNAVAILABLE" };
    }
    if (!response || response.ok !== true) return { ok: false, code: "STATUS_UNAVAILABLE" };
    const result = response.result;
    if (!result || typeof result !== "object") return { ok: false, code: "STATUS_MALFORMED" };
    if (result.protocol_version !== PROTOCOL_VERSION) return { ok: false, code: "STATUS_PROTOCOL" };
    if (result.healthy !== true) return { ok: false, code: "STATUS_UNHEALTHY" };
    if (!isInteger(result.policy_epoch)) return { ok: false, code: "STATUS_EPOCH" };
    if (!isInteger(result.restore_watermark)) return { ok: false, code: "STATUS_MALFORMED" };
    // The v2 status MUST name the authority runtime. Without it a restart
    // could hide behind an equal epoch/watermark; do not downgrade to the
    // legacy optional field.
    if (!isBoundedId(result.authority_instance_id, 128)) {
      return { ok: false, code: "STATUS_INSTANCE" };
    }
    const authorityInstanceId = result.authority_instance_id;
    return {
      ok: true,
      epoch: result.policy_epoch,
      restoreWatermark: result.restore_watermark,
      instanceId: authorityInstanceId,
      // `revision` is deliberately excluded: successful admits bump it.
      fingerprint: stableKey([
        PROTOCOL_VERSION, authorityInstanceId, result.policy_epoch, result.restore_watermark,
      ]),
    };
  }

  async function readWithdrawals(ownerId) {
    const source = resolveAuthority();
    if (source === null || typeof source.maintenanceWithdrawals !== "function") {
      return { ok: false, code: "WITHDRAWALS_UNSUPPORTED" };
    }
    let raw;
    try {
      raw = await source.maintenanceWithdrawals();
    } catch {
      return { ok: false, code: "WITHDRAWALS_UNAVAILABLE" };
    }
    if (raw === null || raw === undefined) return { ok: false, code: "WITHDRAWALS_UNKNOWN" };
    if (!Array.isArray(raw)) return { ok: false, code: "WITHDRAWALS_MALFORMED" };
    if (isDynamicBinding()) {
      // The list must still belong to the owner captured before the read; a
      // rebind while it was in flight could otherwise relay the old owner's
      // reductions under the new alias.
      const stillOwner = ownerState(ownerId);
      if (!stillOwner.ok) return { ok: false, code: stillOwner.code };
    }
    const records = new Map();
    let foreignOwner = false;
    for (const entry of raw) {
      const normalized = normalizeWithdrawal(entry, ownerId);
      if (normalized.kind === "invalid") return { ok: false, code: "WITHDRAWALS_MALFORMED" };
      if (normalized.kind === "other") {
        foreignOwner = true;
        continue;
      }
      const record = normalized.value;
      const key = stableKey([record.scope, record.sources]);
      if (!records.has(key)) records.set(key, record);
    }
    return { ok: true, records: [...records.entries()], foreignOwner };
  }

  async function postWithdrawal(record) {
    const fetchJSON = wire();
    if (fetchJSON === null) return { ok: false, retryable: true, code: "WIRE_UNAVAILABLE" };
    // v2 wire isolation: the server never receives raw canonical source ids
    // (they embed QQ owner/event ids) or the SA owner id. Both admission and
    // withdrawal use the same deterministic `mf:v2:` + sha256 mapping.
    const wireSources = [];
    for (const entry of record.sources) {
      const sourceId = mapV2SourceId(entry.source_id);
      if (sourceId === null) return { ok: false, retryable: true, code: "SOURCE_ID_MAPPING" };
      wireSources.push({ source_id: sourceId, generation: entry.generation });
    }
    const body = {
      // The subject is injected from the verified binding; the SA owner id is
      // deliberately absent from the OV request.
      subject: binding.subject,
      scope: record.scope,
      sources: wireSources,
    };
    let response;
    try {
      response = await fetchJSON("/api/v1/myfish/authority/withdraw", {
        method: "POST",
        body: JSON.stringify(body),
      });
    } catch {
      return { ok: false, retryable: true, code: "WITHDRAW_UNAVAILABLE" };
    }
    return receiptOf(response);
  }

  async function doSync(reason) {
    if (binding === null || binding === undefined) return deny("BINDING_MISSING", { retryable: false });
    if (!subjectMatches()) return deny("SUBJECT_MISMATCH", { retryable: false });
    // Dynamic mode has no deployer owner id: the controlled SA authority is the
    // only source of the current owner, re-resolved for every sync. Static
    // relay semantics stay unchanged (a revoked owner must not stop pending
    // withdrawals from being relayed under the explicit binding).
    const dynamicOwner = isDynamicBinding() ? ownerState() : null;
    if (dynamicOwner !== null && !dynamicOwner.ok) return deny(dynamicOwner.code);
    const boundOwnerId = dynamicOwner === null ? binding.ownerId : dynamicOwner.ownerId;
    const status = await readStatus();
    if (!status.ok) return deny(status.code);
    const applied = applyStatus(status);
    if (!applied.ok) return deny(applied.code);
    const withdrawals = await readWithdrawals(boundOwnerId);
    if (!withdrawals.ok) return deny(withdrawals.code);
    foreignOwnerPresent = withdrawals.foreignOwner === true;
    const currentKeys = new Set();
    for (const [key, record] of withdrawals.records) {
      currentKeys.add(key);
      if (acked.get(key) === fingerprint) continue;
      const receipt = await postWithdrawal(record);
      if (!receipt.ok) return deny(receipt.code);
      // A receipt may never move the server state backwards.
      if (epoch !== null && receipt.epoch < epoch) return deny("WITHDRAW_EPOCH_REGRESSION");
      if (restoreWatermark !== null && receipt.restore_watermark < restoreWatermark) {
        return deny("WITHDRAW_WATERMARK_REGRESSION");
      }
      // Exact post-read: the status observed after the durable write must
      // agree with the receipt, not merely be newer or older.
      const after = await readStatus();
      if (!after.ok) return deny(after.code);
      // The receipt and the confirming status must belong to the same
      // authority runtime; a restart in between invalidates the receipt.
      if (after.instanceId !== status.instanceId) return deny("WITHDRAW_INSTANCE_CHANGED");
      const appliedAfter = applyStatus(after);
      if (!appliedAfter.ok) return deny(appliedAfter.code);
      if (after.epoch !== receipt.epoch || after.restoreWatermark !== receipt.restore_watermark) {
        return deny("WITHDRAW_STATUS_MISMATCH");
      }
      epoch = receipt.epoch;
      restoreWatermark = receipt.restore_watermark;
      const nextFingerprint = stableKey([PROTOCOL_VERSION, after.instanceId, epoch, restoreWatermark]);
      if (nextFingerprint !== fingerprint) {
        acked.clear();
        fingerprint = nextFingerprint;
        bump("withdraw_watermark");
      }
      acked.set(key, fingerprint);
      // Even an applied:false idempotent receipt proves this withdrawal was
      // discovered after some permits were issued; never let a pre-discovery
      // permit survive in the plugin cache.
      bump("withdrawal_relayed");
    }
    for (const key of [...acked.keys()]) if (!currentKeys.has(key)) acked.delete(key);
    if (dynamicOwner !== null) {
      // A rebind while the relay was in flight invalidates this pass: the
      // withdrawal classification above belonged to the previous owner.
      const stillOwner = ownerState(boundOwnerId);
      if (!stillOwner.ok) return deny(stillOwner.code);
    }
    if (foreignOwnerPresent) {
      // Relay of the bound owner's proven reductions already happened above.
      // A valid other-owner fact means this alias may be shared/rebound; never
      // issue a new v2 permit (cached or fresh) from it in this run.
      return blockPermits("FOREIGN_OWNER_WITHDRAWALS");
    }
    if (!ready) bump("ready");
    ready = true;
    lastCode = null;
    log("strict.synced", { reason, epoch, withdrawalCount: withdrawals.records.length });
    return { ok: true, epoch, generation, fingerprint };
  }

  async function sync(reason = "drain") {
    if (syncInFlight !== null) return syncInFlight;
    syncInFlight = doSync(reason)
      .catch(() => deny("SYNC_ERROR"))
      .finally(() => { syncInFlight = null; });
    return syncInFlight;
  }

  /** Cheap read of the SA list; only a change triggers a full sync. */
  async function ensureReady(reason) {
    if (binding === null || binding === undefined) return deny("BINDING_MISSING", { retryable: false });
    if (!subjectMatches()) return deny("SUBJECT_MISMATCH", { retryable: false });
    // Dynamic mode re-resolves the owner on every readiness check; static mode
    // keeps using the explicit binding owner below.
    const dynamicOwner = isDynamicBinding() ? ownerState() : null;
    if (dynamicOwner !== null && !dynamicOwner.ok) return deny(dynamicOwner.code);
    const boundOwnerId = dynamicOwner === null ? binding.ownerId : dynamicOwner.ownerId;
    if (!ready) return sync(reason);
    const withdrawals = await readWithdrawals(boundOwnerId);
    if (!withdrawals.ok) return deny(withdrawals.code);
    if (withdrawals.foreignOwner === true) {
      // Let sync() relay any unacked bound-owner reductions, then block new
      // permits. If everything was already acked, sync() still blocks.
      foreignOwnerPresent = true;
      return sync(reason);
    }
    foreignOwnerPresent = false;
    let pending = false;
    for (const [key] of withdrawals.records) {
      if (acked.get(key) !== fingerprint) { pending = true; break; }
    }
    if (pending) return sync(reason);
    return { ok: true, epoch, generation, fingerprint };
  }

  function check(token) {
    if (!token || token.ok !== true) return false;
    if (!subjectMatches() || !ready) return false;
    if (token.generation !== generation || token.fingerprint !== fingerprint) return false;
    // A dynamic token must carry the owner captured by prepare(); a token
    // without it cannot prove which live owner it was issued for.
    if (isDynamicBinding() && !isBoundedId(token.ownerId, MAX_OWNER)) return false;
    // Verify the owner captured for this token is still the live owner. For a
    // static binding this is exactly `binding.ownerId`; for a dynamic binding
    // it catches a rebind between prepare and recheck.
    return ownerState(token.ownerId).ok;
  }

  /**
   * Prepare one strict admission. Withdrawals are replayed first; the live
   * owner must still equal the explicit binding (or the dynamically resolved
   * owner captured at the start of this admission). A revoked/unbound owner
   * can never admit here (relay has already had its chance in sync()).
   */
  async function prepare() {
    if (binding === null || binding === undefined) return deny("BINDING_MISSING", { retryable: false });
    if (!subjectMatches()) return deny("SUBJECT_MISMATCH", { retryable: false });
    // Dynamic mode has no static owner id: resolve the controlled owner before
    // touching the wire so OWNER_UNBOUND fails closed with no admission call.
    const initialOwner = isDynamicBinding() ? ownerState() : null;
    if (initialOwner !== null && !initialOwner.ok) {
      log("strict.admit_denied", { code: initialOwner.code });
      return { ok: false, code: initialOwner.code, retryable: true };
    }
    // Confirm the v2 protocol/health/epoch on the wire BEFORE this admission
    // or cached permit is trusted, not only at process start.
    const status = await readStatus();
    if (!status.ok) return deny(status.code);
    const applied = applyStatus(status);
    if (!applied.ok) return deny(applied.code);
    const state = await ensureReady("admit");
    if (!state.ok) return state;
    const owner = ownerState(initialOwner === null ? null : initialOwner.ownerId);
    if (!owner.ok) {
      log("strict.admit_denied", { code: owner.code });
      return { ok: false, code: owner.code, retryable: true };
    }
    return {
      ok: true,
      ownerId: owner.ownerId,
      subject: binding.subject,
      epoch,
      generation,
      fingerprint,
    };
  }

  /** Post-await recheck: refresh the SA list and require the same server/owner state. */
  async function recheck(token) {
    if (!check(token)) return false;
    // Time-of-check: protocol/epoch and the SA withdrawal list must still be
    // the same after every admission await.
    const status = await readStatus();
    if (!status.ok) {
      deny(status.code);
      return false;
    }
    const applied = applyStatus(status);
    if (!applied.ok) {
      deny(applied.code);
      return false;
    }
    const state = await ensureReady("recheck");
    return state.ok && check(token);
  }

  return {
    prepare,
    recheck,
    check,
    sync,
    snapshot: () => ({
      bindingMode: binding === null || binding === undefined
        ? "none"
        : (isDynamicBinding() ? "dynamic" : "static"),
      ready,
      generation,
      epoch,
      restoreWatermark,
      instanceId,
      fingerprint,
      lastCode,
      foreignOwnerPresent,
      acked: acked.size,
    }),
    subject: () => binding?.subject ?? null,
    attachClient(source) { clientSource = typeof source === "function" ? source : null; },
    setInvalidateHook(hook) { invalidateHook = typeof hook === "function" ? hook : null; },
    _now: now,
  };
}
