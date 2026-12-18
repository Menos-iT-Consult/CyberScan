import assert from "node:assert/strict";
import test from "node:test";
import { createScanSchema } from "@cyberscan/shared";
import {
  getActiveToolRunner,
  hasActiveToolRunners,
  registerActiveToolRunner,
  type ActiveToolRunner,
} from "../src/runners/active/index.js";

test("active runner registry stays empty unless a runner is explicitly registered", () => {
  assert.equal(hasActiveToolRunners(), false);
  assert.equal(getActiveToolRunner("DEEP"), undefined);

  const runner: ActiveToolRunner = {
    type: "DEEP",
    validateTarget: (target) => target,
    estimateCredits: () => 10,
    run: async () => [],
    parseOutputToFindings: () => [],
  };
  const unregister = registerActiveToolRunner(runner);
  try {
    assert.equal(getActiveToolRunner("DEEP"), runner);
    assert.equal(hasActiveToolRunners(), true);
    assert.throws(() => registerActiveToolRunner(runner), /already registered/);
  } finally {
    unregister();
  }
  assert.equal(getActiveToolRunner("DEEP"), undefined);
  assert.equal(hasActiveToolRunners(), false);
});

test("file uploads cannot be dispatched through the remote scan endpoint", () => {
  const parsed = createScanSchema.safeParse({
    projectId: "00000000-0000-4000-8000-000000000001",
    target: "example.com",
    type: "FILE_SCAN",
    authorization: { authorized: true, acceptedTermsAt: new Date().toISOString() },
  });
  assert.equal(parsed.success, false);
});

test("DNS-verified web security checks remain passive and are accepted by the shared schema", () => {
  const parsed = createScanSchema.safeParse({
    projectId: "00000000-0000-4000-8000-000000000001",
    target: "example.com",
    type: "WEB_SECURITY",
    authorization: { authorized: true, acceptedTermsAt: new Date().toISOString() },
  });
  assert.equal(parsed.success, true);

  const activeParsed = createScanSchema.safeParse({
    projectId: "00000000-0000-4000-8000-000000000001",
    target: "example.com",
    type: "WEB_SECURITY",
    mode: "ACTIVE",
    authorization: { authorized: true, acceptedTermsAt: new Date().toISOString() },
  });
  assert.equal(activeParsed.success, false);
});
