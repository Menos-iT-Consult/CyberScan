import assert from "node:assert/strict";
import test from "node:test";
import {
  createDomainVerificationChallenge,
  matchesVerificationTxtRecord,
} from "../src/domain-verification.js";

test("verification challenge targets the exact allowed domain and a unique TXT name", () => {
  const challenge = createDomainVerificationChallenge([
    { type: "ALLOW_DOMAIN", value: "*.example.com" },
    { type: "ALLOW_DOMAIN", value: "example.com" },
  ], "random-token");

  assert.deepEqual(challenge, {
    domain: "example.com",
    recordName: "_cyberscan-verification.example.com",
    recordValue: "cyberscan-verification=random-token",
  });
});

test("verification challenge requires an exact DNS allow rule", () => {
  assert.equal(createDomainVerificationChallenge([
    { type: "ALLOW_DOMAIN", value: "*.example.com" },
  ], "random-token"), null);
  assert.equal(createDomainVerificationChallenge([
    { type: "ALLOW_CIDR", value: "203.0.113.0/24" },
  ], "random-token"), null);
});

test("TXT verification joins DNS character-string chunks and requires an exact value", () => {
  assert.equal(matchesVerificationTxtRecord([
    ["unrelated=record"],
    ["cyberscan-verification=random-", "token"],
  ], "cyberscan-verification=random-token"), true);
  assert.equal(matchesVerificationTxtRecord([
    ["cyberscan-verification=random-token-extra"],
  ], "cyberscan-verification=random-token"), false);
});
