/**
 * R4 §4.3: project-activation resolution for the OpenViking fork.
 *
 * With `input.myFish` present the broker MUST get a live authority (an explicit `authorityService` for fixtures, else
 * the host-provided `myFishMemoryAuthority`) and a durable revocation state directory. Any missing piece activates a
 * fail-closed broker: only health/status pass and every memory read/write/capture is denied. Without `input.myFish`
 * the fork stays upstream-equivalent.
 */
import { createRevocationLedger } from "./revocation.mjs";

/** The narrow authority methods the broker requires from the host. */
export const AUTHORITY_METHODS = ["currentOwner", "audienceOf", "sourceState", "sentReceipt"];

export function resolveMyFishActivation(input, ctx) {
  const myFish = input?.myFish ?? null;
  if (myFish === null) return { active: false, authority: null, ledger: null, reason: null, brokerAllowedOps: null };
  const candidate = myFish.authorityService ?? (typeof ctx?.get === "function" ? ctx.get("myFishMemoryAuthority") : undefined);
  const authority = AUTHORITY_METHODS.every(name => typeof candidate?.[name] === "function") ? candidate : null;
  if (authority === null) return { active: true, authority: null, ledger: null, reason: "AUTHORITY_MISSING", brokerAllowedOps: ["health", "status"] };
  const stateDir = typeof myFish.stateDir === "string" ? myFish.stateDir : "";
  if (stateDir === "") return { active: true, authority, ledger: null, reason: "STATE_DIR_MISSING", brokerAllowedOps: ["health", "status"] };
  const ledger = createRevocationLedger(stateDir, { now: myFish.now });
  return { active: true, authority, ledger, reason: null, brokerAllowedOps: null };
}
