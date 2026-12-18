import assert from "node:assert/strict";
import test from "node:test";
import { assertVerifiedWebScanAllowed, VerifiedWebScanDeniedError } from "../src/policy/verifiedWebScanGate.js";

const input = {
  project: {
    dnsVerifiedAt: new Date("2026-12-17T00:00:00.000Z"),
    dnsVerificationMethod: "txt_record",
  },
  maxAgeHours: 168,
  now: new Date("2026-12-18T00:00:00.000Z"),
};

test("verified web scan accepts a fresh DNS TXT verification", () => {
  assert.doesNotThrow(() => assertVerifiedWebScanAllowed(input));
});

test("verified web scan rejects missing, stale, future, or non-TXT verification", () => {
  const cases = [
    [{ ...input, project: { ...input.project, dnsVerifiedAt: null } }, "DNS_UNVERIFIED"],
    [{ ...input, project: { ...input.project, dnsVerificationMethod: "none" } }, "DNS_VERIFICATION_METHOD_UNSUPPORTED"],
    [{ ...input, now: new Date("2026-12-25T00:00:01.000Z") }, "DNS_VERIFICATION_EXPIRED"],
    [{ ...input, now: new Date("2026-12-16T00:00:00.000Z") }, "DNS_VERIFICATION_EXPIRED"],
  ] as const;

  for (const [candidate, reason] of cases) {
    assert.throws(
      () => assertVerifiedWebScanAllowed(candidate),
      (error: unknown) => error instanceof VerifiedWebScanDeniedError && error.reason === reason,
    );
  }
});
