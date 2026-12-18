import assert from "node:assert/strict";
import test from "node:test";
import {
  API_KEY_PREFIX,
  createApiKeyCredentials,
  getRequiredApiKeyScope,
  hashApiKey,
  parseBearerApiKey,
} from "../src/api-keys.js";

test("API keys are generated with a live prefix and only a SHA-256 digest is stored", () => {
  const credentials = createApiKeyCredentials();
  assert.match(credentials.secret, /^cyb_live_[A-Za-z0-9_-]{43}$/);
  assert.equal(credentials.keyPrefix, credentials.secret.slice(0, 17));
  assert.equal(credentials.keyHash, hashApiKey(credentials.secret));
  assert.notEqual(credentials.keyHash, credentials.secret);
  assert.equal(credentials.secret.startsWith(API_KEY_PREFIX), true);
});

test("Bearer parsing rejects malformed and non-CyberScan credentials", () => {
  assert.deepEqual(parseBearerApiKey(undefined), { kind: "missing" });
  assert.deepEqual(parseBearerApiKey("Basic abc"), { kind: "invalid" });
  assert.deepEqual(parseBearerApiKey("Bearer other_credential"), { kind: "invalid" });
  assert.deepEqual(parseBearerApiKey(["Bearer cyb_live_token"]), { kind: "invalid" });
  assert.deepEqual(parseBearerApiKey("Bearer cyb_live_token-123"), { kind: "key", secret: "cyb_live_token-123" });
});

test("API-key scopes are restricted to explicitly supported endpoint methods", () => {
  assert.equal(getRequiredApiKeyScope("/v1/projects", "GET"), "scope:read");
  assert.equal(getRequiredApiKeyScope("/v1/projects/id/active-scan", "GET"), "scope:read");
  assert.equal(getRequiredApiKeyScope("/v1/scans", "POST"), "scans:write");
  assert.equal(getRequiredApiKeyScope("/v1/scans/00000000-0000-4000-8000-000000000001/report", "GET"), "reports:read");
  assert.equal(getRequiredApiKeyScope("/v1/projects/id/scopes", "POST"), null);
  assert.equal(getRequiredApiKeyScope("/v1/api-keys", "POST"), null);
});
