import assert from "node:assert/strict";
import { after, test } from "node:test";
import { fastify } from "../src/server.js";

after(async () => {
  await fastify.close();
});

test("live OpenAPI document exposes the documented API routes and schemas", async () => {
  const response = await fastify.inject({ method: "GET", url: "/openapi.json" });
  assert.equal(response.statusCode, 200);
  const document = response.json();

  assert.equal(document.openapi, "3.1.0");
  assert.ok(document.paths["/health"]?.get);
  assert.ok(document.paths["/v1/api-keys"]?.post);
  assert.ok(document.paths["/v1/api-keys/{id}"]?.delete);
  assert.ok(document.paths["/v1/projects/{id}/scopes"]?.post);
  assert.ok(document.paths["/v1/scans/upload"]?.post);
  assert.ok(document.components.schemas.ApiKeyCreate);
  assert.ok(document.components.schemas.ScanReport);
  assert.ok(document.components.schemas.ScanResource);
  assert.ok(document.components.schemas.ActiveScanDenied);
  assert.ok(document.components.schemas.VerifiedWebScanDenied);
  assert.ok(document.components.securitySchemes.bearerAuth);
  assert.ok(document.paths["/v1/scans"].post.security.some((scheme: Record<string, unknown>) => scheme.bearerAuth));
  assert.ok(document.tags.some((tag: { name: string }) => tag.name === "Scans"));
  assert.match(document.info.description, /X-RateLimit-Remaining/);
  assert.match(document.info.description, /DNS TXT-verified web security posture/);
  assert.ok(document.components.schemas.ScanRequest.properties.type.enum.includes("WEB_SECURITY"));
  assert.match(document.info.description, /```python/);
});

test("interactive docs load the live specification and include usage examples", async () => {
  const response = await fastify.inject({ method: "GET", url: "/docs" });
  assert.equal(response.statusCode, 200);
  assert.match(response.headers["content-type"] ?? "", /text\/html/);
  assert.match(response.body, /openapi\.json/);
  assert.match(response.body, /#f5f5f4/);
  assert.match(response.body, /withCredentials: true/);
});
