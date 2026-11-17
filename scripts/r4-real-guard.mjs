#!/usr/bin/env node
/**
 * R4D-08 guard: `test:r4-real` refuses to run without the full real-service
 * binding (run id, approved isolated endpoint, single test namespace). This is
 * a fail-closed entry, not a test: the real OV matrix is driven by the batch
 * controller with its own metered budget, never by a bare npm script.
 */
const required = ["MYFISH_R4_RUN_ID", "MYFISH_R4_OV_ENDPOINT", "MYFISH_R4_TEST_NAMESPACE"];
const missing = required.filter((name) => !process.env[name]);
if (missing.length > 0) {
  console.error(`test:r4-real refused: missing binding env vars: ${missing.join(", ")}`);
  console.error("The real OV matrix runs only through the R4 batch controller with a bound run id, an approved isolated endpoint and a single test namespace.");
  process.exit(2);
}
console.error("test:r4-real: binding present; the real matrix is executed by the batch controller, not this script (nothing to run here by design).");
process.exit(2);
