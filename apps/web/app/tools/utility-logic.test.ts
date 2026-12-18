import assert from "node:assert/strict";
import test from "node:test";
import { analyzeSecurityHeaders, estimatePasswordStrength, inspectUrl } from "./utility-logic.js";

test("header analysis handles repeated cookies and validates header syntax", () => {
  const result = analyzeSecurityHeaders([
    "HTTP/1.1 200 OK",
    "Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Lax",
    "Set-Cookie: preference=dark",
    "X-Content-Type-Options: nosniff",
  ].join("\n"));

  assert.equal(result.headers["set-cookie"].length, 2);
  assert.equal(result.assessments.find((assessment) => assessment.name === "Set-Cookie: session")?.status, "present");
  assert.equal(result.assessments.find((assessment) => assessment.name === "Set-Cookie: preference")?.status, "review");
  assert.throws(() => analyzeSecurityHeaders("invalid header"), /Invalid header line/);
});

test("password estimates flag obvious patterns and favor long diverse passphrases", () => {
  assert.equal(estimatePasswordStrength("password123").score, 1);
  assert.equal(estimatePasswordStrength("Tide!Garden7Copper-River").label, "Very strong");
});

test("URL inspection identifies credential-bearing and insecure URLs", () => {
  const result = inspectUrl("http://user:secret@example.com:8080/path?q=1#section");
  assert.equal(result.hasCredentials, true);
  assert.equal(result.port, "8080");
  assert.ok(result.warnings.some((warning) => warning.includes("not encrypted")));
  assert.ok(result.warnings.some((warning) => warning.includes("user information")));
  assert.throws(() => inspectUrl("javascript:alert(1)"), /Only HTTP and HTTPS/);
});
