/**
 * R4 §4.3: project-activation resolution for the OpenViking fork.
 *
 * With `input.myFish` present the broker MUST get a live authority (an explicit `authorityService` for fixtures, else
 * the host-provided `myFishMemoryAuthority`) and a durable revocation state directory. Any missing piece limits the
 * broker to health/status only; every memory read/write/capture is denied. Without `input.myFish` the fork stays
 * upstream-equivalent.
 *
 * Z1-B timing delta: the SA registers `myFishMemoryAuthority` through cordis, which may land AFTER this plugin's
 * `apply`. The authority is therefore resolved lazily (`resolveAuthority` re-reads `ctx.get` per call) and the broker
 * receives a live `allowedOpsGate` whose `has` re-checks readiness per operation — a late-arriving authority expands
 * the gate to the full op set without re-applying or restarting the plugin. The gate never grants an op the host
 * policy excluded, and while the authority is missing only health/status pass (fail-closed floor, not a permanent
 * latch).
 */
import { createRevocationLedger } from "./revocation.mjs";

/** The narrow authority methods the broker requires from the host. */
export const AUTHORITY_METHODS = ["currentOwner", "audienceOf", "sourceState", "sentReceipt"];

/** Ops always permitted while the authority is still missing. */
export const MINIMAL_ALLOWED_OPS = ["health", "status"];

/**
 * The default broker allow list. Mirrors `createMyFishBroker`'s built-in defaults in access-view.mjs (that module is
 * not importable from here without a cycle risk and its default is the source of truth); a test asserts parity.
 */
const DEFAULT_ALLOWED_OPS = ["health", "session.ensure", "session.metadata", "status", "skills", "read", "list", "search", "capture.write", "commit", "fs.delete"];

export function resolveMyFishActivation(input, ctx) {
  const myFish = input?.myFish ?? null;
  if (myFish === null) {
    return { active: false, authority: null, ledger: null, reason: null, brokerAllowedOps: null, authorityReady: false, resolveAuthority: null, isReady: null, allowedOpsGate: null };
  }
  const stateDir = typeof myFish.stateDir === "string" ? myFish.stateDir : "";
  const ledger = stateDir === "" ? null : createRevocationLedger(stateDir, { now: myFish.now });
  // Lazy resolution: re-evaluated on every access so a late-arriving `myFishMemoryAuthority` (or fixture
  // `authorityService` swap) is picked up without re-applying the plugin. Cheap: a ctx.get plus a shape check.
  const resolveAuthority = () => {
    const candidate = myFish.authorityService ?? (typeof ctx?.get === "function" ? ctx.get("myFishMemoryAuthority") : undefined);
    return AUTHORITY_METHODS.every(name => typeof candidate?.[name] === "function") ? candidate : null;
  };
  const authority = resolveAuthority();
  const reason = authority === null ? "AUTHORITY_MISSING" : (stateDir === "" ? "STATE_DIR_MISSING" : null);
  const isReady = () => resolveAuthority() !== null && stateDir !== "";
  // Live gate: the broker keeps a reference to this Set (`policy.allowedOps instanceof Set` is used as-is), so an
  // overridden `has` re-checks readiness per call. health/status always pass; the remaining ops only once ready and
  // only inside the host policy's allow list.
  const minimal = new Set(MINIMAL_ALLOWED_OPS);
  const fullOps = new Set(myFish.policy?.allowedOps ?? DEFAULT_ALLOWED_OPS);
  // R4/R5 closeout (package B): the server-side admission surface is reachable
  // only while the host turns the permit feature on; without it the op stays
  // unknown and the broker denies it like every other unlisted path.
  if (myFish.authorityAdmission === true) fullOps.add("authority");
  const allowedOpsGate = new Set(isReady() ? fullOps : minimal);
  allowedOpsGate.has = op => minimal.has(op) || (isReady() && fullOps.has(op));
  return {
    active: true,
    authority,
    ledger,
    reason,
    brokerAllowedOps: isReady() ? null : [...minimal],
    // Apply-time snapshot for the startup log: does the authority exist yet?
    authorityReady: authority !== null,
    resolveAuthority,
    isReady,
    allowedOpsGate,
  };
}
