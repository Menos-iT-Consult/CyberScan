import Fastify from "fastify";
import swagger from "@fastify/swagger";

export const fastify = Fastify({ logger: true });

await fastify.register(swagger, {
  openapi: {
    openapi: "3.1.0",
    info: {
      title: "CyberScan API",
      version: "1.0.0",
      description: "Authenticated, authorized passive reconnaissance API. Enabled read-only checks: DNS (1 credit), email security (1), RDAP/ASN (1), TLS/HTTP headers (2), and archived URLs (2).",
    },
    servers: [{ url: "/api", description: "Same-origin application API" }],
    components: {
      securitySchemes: {
        sessionCookie: {
          type: "apiKey",
          in: "cookie",
          name: "better-auth.session_token",
          description: "Sign in through the web application. API keys are not enabled.",
        },
      },
    },
  },
});

const openApi = {
  openapi: "3.1.0",
  info: {
    title: "CyberScan API",
    version: "1.0.0",
    description: "Authenticated, authorized passive reconnaissance API. Enabled read-only checks: DNS (1 credit), email security (1), RDAP/ASN (1), TLS/HTTP headers (2), and archived URLs (2).",
  },
  servers: [{ url: "/api", description: "Same-origin application API" }],
  components: {
    securitySchemes: {
      sessionCookie: {
        type: "apiKey",
        in: "cookie",
        name: "better-auth.session_token",
        description: "Sign in through the web application. API keys are not enabled.",
      },
    },
    schemas: {
      ScanRequest: {
        type: "object",
        required: ["projectId", "target", "type", "authorization"],
        properties: {
          projectId: { type: "string", format: "uuid" },
          target: { type: "string", example: "example.com" },
          type: { type: "string", enum: ["DNS", "TLS_HEADERS", "EMAIL_SECURITY", "RDAP_ASN", "ARCHIVE_URLS"] },
          options: {
            type: "object",
            additionalProperties: false,
            properties: { dkimSelector: { type: "string", minLength: 1, maxLength: 63, pattern: "^[A-Za-z0-9_-]+$" } },
            description: "Email-security only. Checks exactly the supplied DKIM selector; selector guessing is not performed.",
          },
          authorization: {
            type: "object",
            required: ["authorized", "acceptedTermsAt"],
            properties: {
              authorized: { type: "boolean", const: true },
              acceptedTermsAt: { type: "string", format: "date-time" },
            },
          },
        },
      },
      ScanAccepted: {
        type: "object",
        properties: {
          jobId: { type: "string", format: "uuid" },
          status: { type: "string", const: "QUEUED" },
          creditsReserved: { type: "integer", minimum: 1 },
        },
      },
      Error: {
        type: "object",
        properties: {
          error: { type: "string" },
          message: { type: "string" },
        },
      },
    },
  },
  paths: {
    "/v1/projects": {
      get: {
        summary: "List projects owned by the authenticated user",
        security: [{ sessionCookie: [] }],
        responses: { "200": { description: "Owned projects" }, "401": { description: "Authentication required" } },
      },
      post: {
        summary: "Create an authorized project and initial scope",
        security: [{ sessionCookie: [] }],
        responses: { "201": { description: "Persisted project" }, "422": { description: "Invalid project or scope rules" } },
      },
    },
    "/v1/projects/{id}/verification-token": {
      post: {
        summary: "Get the DNS TXT ownership challenge for a project domain",
        description: "Returns a TXT record name and value for an exact allowed domain. Ownership verification does not enable active scanners.",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": { description: "DNS TXT record to publish" },
          "401": { description: "Authentication required" },
          "422": { description: "No exact domain allow rule exists" },
        },
      },
    },
    "/v1/projects/{id}/verify-domain": {
      post: {
        summary: "Verify project domain ownership with DNS TXT",
        description: "Checks for the exact generated TXT value. Scope changes invalidate prior verification.",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": { description: "Domain verified" },
          "401": { description: "Authentication required" },
          "409": { description: "TXT record not yet found or verification challenge missing" },
          "503": { description: "DNS verification service unavailable" },
        },
      },
    },
    "/v1/scans": {
      get: {
        summary: "List scans owned by the authenticated user",
        security: [{ sessionCookie: [] }],
        responses: { "200": { description: "Persisted scans" }, "401": { description: "Authentication required" } },
      },
      post: {
        summary: "Queue an in-scope passive scan",
        description: "Costs: DNS 1, EMAIL_SECURITY 1, RDAP_ASN 1, TLS_HEADERS 2, ARCHIVE_URLS 2 credits. Scope and public-address checks run before a credit hold. Launches are limited to 5 per user per minute and 1 per target every 30 seconds. Email and archive tools require a domain; RDAP/ASN accepts a domain or public IP.",
        security: [{ sessionCookie: [] }],
        parameters: [{
          name: "Idempotency-Key",
          in: "header",
          required: true,
          schema: { type: "string", minLength: 1, maxLength: 128 },
          description: "Reuse the same key when retrying the same scan request.",
        }],
        requestBody: {
          required: true,
          content: { "application/json": { schema: { $ref: "#/components/schemas/ScanRequest" }, example: {
            projectId: "00000000-0000-4000-8000-000000000001",
            target: "example.com",
            type: "EMAIL_SECURITY",
            options: { dkimSelector: "selector1" },
            authorization: { authorized: true, acceptedTermsAt: "2026-01-01T12:00:00.000Z" },
          } } },
        },
        responses: {
          "202": { description: "Durably queued scan", content: { "application/json": { schema: { $ref: "#/components/schemas/ScanAccepted" } } } },
          "402": { description: "Insufficient credits", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "403": { description: "Target is outside scope or resolves to a blocked address" },
          "422": { description: "Invalid or disabled scan type, unsupported target, or invalid options" },
          "429": { description: "Scan launch rate limit exceeded" },
        },
      },
    },
    "/v1/scans/{id}": {
      get: {
        summary: "Get scan status",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: { "200": { description: "Scan status" }, "404": { description: "Scan not found" } },
      },
    },
    "/v1/scans/{id}/logs": {
      get: {
        summary: "Get persisted scan logs",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: { "200": { description: "Ordered scan log timeline" } },
      },
    },
    "/v1/scans/{id}/stream": {
      get: {
        summary: "Stream scan logs over Server-Sent Events",
        description: "Events are persisted and replayed; reconnects honor Last-Event-ID. Event names are log and complete.",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: { "200": { description: "text/event-stream" } },
      },
    },
    "/v1/scans/{id}/report": {
      get: {
        summary: "Read a scan report",
        description: "Use ?format=markdown to download a Markdown report; otherwise returns JSON.",
        security: [{ sessionCookie: [] }],
        parameters: [
          { name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } },
          { name: "format", in: "query", required: false, schema: { type: "string", enum: ["json", "markdown"], default: "json" } },
        ],
        responses: { "200": { description: "Scan report" }, "202": { description: "Report is still being generated" } },
      },
    },
    "/v1/findings": {
      get: {
        summary: "List findings across owned projects",
        security: [{ sessionCookie: [] }],
        responses: { "200": { description: "Persisted findings" } },
      },
    },
    "/v1/credits/balance": {
      get: {
        summary: "Read the current credit balance and ledger",
        security: [{ sessionCookie: [] }],
        responses: { "200": { description: "Current balance and recent ledger entries" } },
      },
    },
  },
};

fastify.get("/health", async () => ({ ok: true, service: "cyberscan-api-docs", timestamp: new Date().toISOString() }));
fastify.get("/openapi.json", async () => openApi);
fastify.get("/docs", async (_request, reply) => {
  reply.type("text/html; charset=utf-8");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>CyberScan API Documentation</title><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css"/>
<style>body{margin:0;background:#0c0a09}.swagger-ui{max-width:1180px;margin:auto}.swagger-ui .topbar{display:none}.swagger-ui .info .title,.swagger-ui .scheme-container,.swagger-ui .opblock-tag,.swagger-ui .opblock-description-wrapper p{color:#fafaf9}.swagger-ui .scheme-container{background:#1c1917;border:1px solid #292524}</style></head>
<body><div id="swagger-ui"></div><script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script><script>SwaggerUIBundle({url:'openapi.json',dom_id:'#swagger-ui',deepLinking:true,persistAuthorization:true,layout:'BaseLayout'});</script></body></html>`;
});
