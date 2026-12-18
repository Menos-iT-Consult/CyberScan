import assert from "node:assert/strict";
import test from "node:test";
import { loadRuntimeConfig } from "../src/config.js";

test("runtime configuration parses defaults and explicit booleans", () => {
  assert.deepEqual(loadRuntimeConfig({}), {
    ALLOW_ACTIVE_SCANNERS: false,
    DNS_VERIFY_MAX_AGE_HOURS: 168,
    ACTIVE_SCAN_MAX_CONCURRENCY_PER_PROJECT: 1,
    CLAMAV_ENABLED: false,
    CLAMAV_MODE: "clamd",
    CLAMAV_HOST: "127.0.0.1",
    CLAMAV_PORT: 3310,
    CLAMAV_TIMEOUT_MS: 30000,
  });
  assert.equal(loadRuntimeConfig({ ALLOW_ACTIVE_SCANNERS: "false" }).ALLOW_ACTIVE_SCANNERS, false);
  assert.equal(loadRuntimeConfig({ ALLOW_ACTIVE_SCANNERS: "true" }).ALLOW_ACTIVE_SCANNERS, true);
  assert.throws(() => loadRuntimeConfig({ CLAMAV_PORT: "70000" }));
});
