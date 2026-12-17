import assert from "node:assert/strict";
import test from "node:test";
import { cidrContains, ipv4Blocked, ipv6Blocked, validateScope } from "../src/scope.js";

test("exact domain rules do not implicitly authorize subdomains", () => {
  const rules = [{ type: "ALLOW_DOMAIN", value: "example.com" }];
  assert.equal(validateScope("example.com", rules).allowed, true);
  assert.equal(validateScope("sub.example.com", rules).allowed, false);
});

test("wildcard allow rules include the apex and subdomains, while deny rules take precedence", () => {
  const rules = [
    { type: "ALLOW_DOMAIN", value: "*.example.com" },
    { type: "DENY_DOMAIN", value: "private.example.com" },
  ];
  assert.equal(validateScope("example.com", rules).allowed, true);
  assert.equal(validateScope("sub.example.com", rules).allowed, true);
  assert.equal(validateScope("private.example.com", rules).allowed, false);
});

test("blocks reserved IPv4 and IPv4-mapped IPv6 destinations", () => {
  assert.equal(ipv4Blocked("10.0.0.2"), true);
  assert.equal(ipv4Blocked("192.0.2.1"), true);
  assert.equal(ipv6Blocked("::ffff:127.0.0.1"), true);
  assert.equal(ipv6Blocked("::ffff:7f00:1"), true);
  assert.equal(ipv6Blocked("fe80::1"), true);
});

test("matches IPv6 CIDR scope rules", () => {
  const rules = [{ type: "ALLOW_CIDR", value: "2001:4860::/32" }];
  assert.equal(validateScope("2001:4860:4860::8888", rules).allowed, true);
  assert.equal(validateScope("2001:db8::1", rules).allowed, false);
  assert.equal(cidrContains("2001:4860::/33", "2001:4860:8000::1"), false);
});
