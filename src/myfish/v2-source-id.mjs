/**
 * Strict-v2 wire source id mapping.
 *
 * Raw canonical inbound source ids embed the QQ owner/event/thread identifiers
 * (for example `inbound:qq:...`). They stay inside the process and in the
 * v1 wire. The strict-v2 admission and withdrawal bodies ONLY carry
 * `mf:v2:` + sha256(raw id), a deterministic pseudonym the server can compare
 * across admission/withdrawal without ever seeing the raw actor/event id.
 *
 * The same function is used by both paths; no v1 path calls it.
 */
import { createHash } from "node:crypto";

export const V2_SOURCE_PREFIX = "mf:v2:";

/** Deterministic v2 wire id, or null for an invalid raw id. */
export function mapV2SourceId(raw) {
  if (typeof raw !== "string" || raw === "" || raw.includes("\0")) return null;
  return V2_SOURCE_PREFIX + createHash("sha256").update(raw, "utf8").digest("hex");
}
