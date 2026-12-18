import assert from "node:assert/strict";
import test from "node:test";
import { ActiveScanDeniedError, assertActiveScanAuthorized } from "../src/policy/activeScanGate.js";

const verifiedAt = new Date("2026-12-17T00:00:00.000Z");
const input = {
  env: { ALLOW_ACTIVE_SCANNERS: true, DNS_VERIFY_MAX_AGE_HOURS: 168 },
  scopeValidation: { inScope: true, ssrfChecksPassed: true },
  project: { activeScanEnabled: true, dnsVerifiedAt: verifiedAt },
  now: new Date("2026-12-18T00:00:00.000Z"),
};

test("active scan policy accepts a recent verified and opted-in in-scope project", () => {
  assert.doesNotThrow(() => assertActiveScanAuthorized(input));
});

test("active scan policy denies each missing gate with a typed reason", () => {
  const cases = [
    [{ ...input, env: { ...input.env, ALLOW_ACTIVE_SCANNERS: false } }, "GLOBAL_DISABLED"],
    [{ ...input, scopeValidation: { inScope: false, ssrfChecksPassed: true } }, "OUT_OF_SCOPE"],
    [{ ...input, scopeValidation: { inScope: true, ssrfChecksPassed: false } }, "OUT_OF_SCOPE"],
    [{ ...input, project: { ...input.project, activeScanEnabled: false } }, "OPT_IN_REQUIRED"],
    [{ ...input, project: { ...input.project, dnsVerifiedAt: null } }, "DNS_UNVERIFIED"],
    [{ ...input, now: new Date("2026-12-26T00:00:01.000Z") }, "DNS_VERIFICATION_EXPIRED"],
  ] as const;
  for (const [candidate, reason] of cases) {
    assert.throws(
      () => assertActiveScanAuthorized(candidate),
      (error: unknown) => error instanceof ActiveScanDeniedError && error.reason === reason,
    );
  }
});
