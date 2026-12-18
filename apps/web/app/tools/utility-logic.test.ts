import assert from "node:assert/strict";
import test from "node:test";
import {
  analyzeCspPolicy,
  analyzeDnsPosture,
  analyzeSecurityHeaders,
  analyzeSecurityTxt,
  estimatePasswordStrength,
  inspectUrl,
} from "./utility-logic.js";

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

test("CSP analysis flags broad script sources and duplicate directives", () => {
  const safe = analyzeCspPolicy("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'");
  assert.ok(safe.checks.every((check) => check.status === "good"));

  const risky = analyzeCspPolicy("default-src 'self'; script-src 'self' 'unsafe-inline' *; script-src 'none'");
  assert.ok(risky.checks.some((check) => check.name === "script-src 'unsafe-inline'" && check.status === "risk"));
  assert.ok(risky.checks.some((check) => check.name === "Duplicate script-src" && check.status === "review"));
  assert.throws(() => analyzeCspPolicy(""), /Paste a Content-Security-Policy/);
});

test("security.txt validation requires a contact and future timezone-qualified expiry", () => {
  const valid = analyzeSecurityTxt(
    "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z",
    new Date("2026-01-01T00:00:00Z"),
  );
  assert.ok(valid.checks.every((check) => check.status === "good"));

  const expired = analyzeSecurityTxt("Contact: https://example.com/security\nExpires: 2020-01-01T00:00:00Z", new Date("2026-01-01T00:00:00Z"));
  assert.equal(expired.checks.find((check) => check.name === "Expires")?.status, "risk");
  assert.throws(() => analyzeSecurityTxt("Contact https://example.com"), /Invalid security.txt field/);
});

test("DNS posture checks pasted records without assuming blank means DNS absence", () => {
  const checks = analyzeDnsPosture({
    spf: "v=spf1 +all",
    dmarc: "v=DMARC1; p=none",
    caa: "",
    mtaSts: "v=STSv1; id=20261218",
    tlsRpt: "v=TLSRPTv1; rua=mailto:tlsrpt@example.com",
    dnssec: "disabled",
  });
  assert.equal(checks.find((check) => check.name === "SPF")?.status, "risk");
  assert.equal(checks.find((check) => check.name === "DMARC")?.status, "review");
  assert.equal(checks.find((check) => check.name === "CAA")?.status, "not-provided");
  assert.equal(checks.find((check) => check.name === "DNSSEC")?.status, "review");
});
