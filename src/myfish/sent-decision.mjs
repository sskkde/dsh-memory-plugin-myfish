/**
 * rev5 (D1): the closed mapping from the SA authority's `canonicalSent` answer to the capture gate's three-way
 * decision. Kept as a tiny pure helper so the dropped-vs-pending distinction is directly testable without the
 * host-only plugin deps (`index.mjs` cannot load in an isolated environment).
 *
 * - `ok` → "sent": the only state that may reach the provider.
 * - `RECEIPT_NOT_SENT` → "pending": the ONE deferrable state (the send may still be in flight).
 * - `SENT_DROPPED` → "denied": a binding whose Outbox intent was durably dropped can never become sent; before the
 *   authority distinguished dropped from pending, this case answered the retryable pending refusal and
 *   `replayPending` blocked the whole queue behind a stale head item forever.
 * - Every other code (unbound drafts on replay, unknown shapes) → "denied"; nothing else is ever queued.
 */
export function sentDecisionFromAuthority(decision) {
  if (decision?.ok === true) return "sent";
  return decision?.code === "RECEIPT_NOT_SENT" ? "pending" : "denied";
}
