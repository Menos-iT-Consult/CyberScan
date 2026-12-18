import assert from "node:assert/strict";
import test from "node:test";
import { getToolRunner } from "../src/tool-registry.js";

test("the runner registry only exposes enabled passive scan types", () => {
  assert.equal(getToolRunner("DNS")?.estimateCredits(), 1);
  assert.equal(getToolRunner("RDAP_ASN")?.estimateCredits(), 1);
  assert.equal(getToolRunner("TLS_HEADERS")?.estimateCredits(), 2);
  assert.equal(getToolRunner("WEB_SECURITY")?.estimateCredits(), 3);
  assert.equal(getToolRunner("THEHARVESTER"), undefined);
  assert.equal(getToolRunner("WAPITI"), undefined);
});

test("every registered runner enforces project scope before network resolution", async () => {
  const runner = getToolRunner("DNS");
  assert.ok(runner);
  await assert.rejects(runner.validateTarget("example.com", []), /outside the project's authorized scope/i);
});

test("domain-only passive tools reject IP literals", async () => {
  const runner = getToolRunner("EMAIL_SECURITY");
  assert.ok(runner);
  await assert.rejects(
    runner.validateTarget("192.168.1.2", [{ type: "ALLOW_CIDR", value: "192.168.1.0/24" }]),
    /requires a domain name/i,
  );
  const webRunner = getToolRunner("WEB_SECURITY");
  assert.ok(webRunner);
  await assert.rejects(
    webRunner.validateTarget("192.168.1.2", [{ type: "ALLOW_CIDR", value: "192.168.1.0/24" }]),
    /requires a domain name/i,
  );
});
