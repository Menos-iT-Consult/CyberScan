import Fastify from "fastify";
import swagger from "@fastify/swagger";
import { loadRuntimeConfig } from "@cyberscan/core/config";
import { isMalwareScannerReady } from "@cyberscan/core/security/malwareScanner";
import { API_KEY_PREFIX } from "./api-keys.js";
import { API_KEY_SCOPES } from "@cyberscan/shared";
import { isScanWorkerReady } from "./queue.js";

const apiDescription = [
  "Authenticated APIs for authorized, scope-limited reconnaissance and malware screening.",
  "### Authentication",
  `Use a CyberScan session cookie or create a scoped API key from Settings. Send API keys as \`Authorization: Bearer ${API_KEY_PREFIX}<secret>\`; the full secret is shown only once. Supported scopes are ${API_KEY_SCOPES.map((scope) => `\`${scope}\``).join(", ")}. API keys may list projects, launch scans, and read scans/reports; project changes and credential management remain session-only.`,
  "### Authorization and safety",
  "Create a project with explicit allow rules before launching a scan. Targets are checked against project scope and public-address safeguards. Each launch requires an explicit authorization confirmation. Active mode is default-deny and additionally requires the server flag, fresh DNS TXT verification, project opt-in, and an explicitly registered runner.",
  "### Scan credits",
  "| Check | Credits |",
  "| --- | ---: |",
  "| DNS, email security, RDAP/ASN | 1 |",
  "| TLS and HTTP headers, archived URLs | 2 |",
  "| DNS TXT-verified web security posture | 3 |",
  "| Uploaded-file malware screening | 1 |",
  "Credits are reserved before work starts and refunded after internal worker failures. DNS TXT-verified web security checks perform DNS lookups, a TLS handshake, and one HTTPS HEAD request only; they do not crawl, fuzz, or send exploit payloads. Worker readiness is checked before reserving credits; unavailable workers return 503. Scan launch burst limits are separate from credits; successful scan responses include `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` headers.",
  "### Idempotency and asynchronous scans",
  "Supply an `Idempotency-Key` to `POST /v1/scans`. Reuse it only when retrying the same request. Scan creation returns `202 Accepted` with a `jobId`; poll the scan resource or connect to its SSE stream for progress. Reports are available as JSON or Markdown.",
  "### DNS-verified web posture example",
  "Use `type: \"WEB_SECURITY\"` for the 3-credit posture review. The project must have a fresh `txt_record` ownership verification, the target must be an in-scope domain resolving only to public addresses, and the requester must confirm authorization. It performs DNS lookups, a TLS handshake, and a single HTTPS HEAD request; it does not crawl or send exploit payloads.",
  "```json\n{\"projectId\":\"<PROJECT_UUID>\",\"target\":\"example.com\",\"type\":\"WEB_SECURITY\",\"authorization\":{\"authorized\":true,\"acceptedTermsAt\":\"<ISO_TIMESTAMP>\"}}\n```",
  "### Live log events",
  "The scan stream emits `log` events with a JSON payload containing `id`, `sequence`, `timestamp`, `level`, `stage`, `message`, and optional `metadata`. Persisted events are replayed when a client reconnects.",
  "### Request examples",
  "Replace identifiers and credentials with values from your own account. Never share or commit session cookies or API keys.",
  "```bash\ncurl -X POST 'https://your-cyberscan.example/api/v1/scans' \\\n  -H 'Content-Type: application/json' \\\n  -H 'Cookie: better-auth.session_token=<SESSION_COOKIE>' \\\n  -H 'Idempotency-Key: <UNIQUE_KEY>' \\\n  --data '{\"projectId\":\"<PROJECT_UUID>\",\"target\":\"example.com\",\"type\":\"DNS\",\"authorization\":{\"authorized\":true,\"acceptedTermsAt\":\"2026-12-18T12:00:00.000Z\"}}'\n```",
  "```bash\ncurl 'https://your-cyberscan.example/api/v1/projects' \\\n  -H 'Authorization: Bearer cyb_live_<API_KEY>'\n```",
  "```typescript\nconst response = await fetch('/api/v1/scans', {\n  method: 'POST',\n  credentials: 'same-origin',\n  headers: {\n    'Content-Type': 'application/json',\n    'Idempotency-Key': crypto.randomUUID(),\n  },\n  body: JSON.stringify({\n    projectId: '<PROJECT_UUID>',\n    target: 'example.com',\n    type: 'DNS',\n    authorization: { authorized: true, acceptedTermsAt: new Date().toISOString() },\n  }),\n});\nconst scan = await response.json();\n```",
  "```python\nimport requests\n\nsession = requests.Session()\nsession.cookies.set('better-auth.session_token', '<SESSION_COOKIE>')\nresponse = session.post(\n    'https://your-cyberscan.example/api/v1/scans',\n    headers={'Idempotency-Key': '<UNIQUE_KEY>'},\n    json={\n        'projectId': '<PROJECT_UUID>',\n        'target': 'example.com',\n        'type': 'DNS',\n        'authorization': {'authorized': True, 'acceptedTermsAt': '2026-12-18T12:00:00.000Z'},\n    },\n)\nprint(response.status_code, response.json())\n```",
  "### Report shape",
  "A completed report contains `id`, `scanId`, `executiveSummary`, `assetBreakdown`, `findings`, `suggestions`, optional `researcherNotes`, and `generatedAt`. Each finding includes its tool, severity, title, description, remediation, and optional location/evidence.",
  "### File uploads",
  "Upload a raw `application/octet-stream` body to `POST /v1/scans/upload` (maximum 4 MiB). Files are scanned by ClamAV before any further use and deleted from temporary storage afterward. Uploads fail closed with `503 UPLOAD_SCANNING_DISABLED` if malware scanning is disabled or unavailable; infected files return `422 MALWARE_DETECTED`.",
].join("\n\n");

export const fastify = Fastify({ logger: true });

await fastify.register(swagger, {
  openapi: {
    openapi: "3.1.0",
    info: {
      title: "CyberScan API",
      version: "1.0.0",
      description: apiDescription,
    },
    servers: [{ url: "/api", description: "Same-origin application API" }],
    tags: [
      { name: "Authentication", description: "Session authentication and scoped API-key lifecycle." },
      { name: "Projects", description: "Project ownership and in-scope asset rules." },
      { name: "Authorization", description: "DNS ownership verification and active-scan policy gates." },
      { name: "Scans", description: "Create, list, and stream authorized scan jobs." },
      { name: "Reports", description: "Persisted scan logs, findings, and report exports." },
      { name: "Credits", description: "Credit balance and ledger." },
      { name: "Health", description: "Service, scan-worker, and malware-scanner readiness." },
    ],
    components: {
      securitySchemes: {
        sessionCookie: {
          type: "apiKey",
          in: "cookie",
          name: "better-auth.session_token",
          description: "Session cookie for interactive use in the web application.",
        },
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "cyb_live_...",
          description: "Scoped API key created from Settings. The secret is returned only once.",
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
    description: apiDescription,
  },
  servers: [{ url: "/api", description: "Same-origin application API" }],
  tags: [
    { name: "Authentication", description: "Session authentication and scoped API-key lifecycle." },
    { name: "Projects", description: "Project ownership and in-scope asset rules." },
    { name: "Authorization", description: "DNS ownership verification and active-scan policy gates." },
    { name: "Scans", description: "Create, list, and stream authorized scan jobs." },
    { name: "Reports", description: "Persisted scan logs, findings, and report exports." },
    { name: "Credits", description: "Credit balance and ledger." },
    { name: "Health", description: "Service and malware-scanner readiness." },
  ],
  components: {
    securitySchemes: {
      sessionCookie: {
        type: "apiKey",
        in: "cookie",
        name: "better-auth.session_token",
        description: "Session cookie for interactive use in the web application.",
      },
      bearerAuth: {
        type: "http",
        scheme: "bearer",
        bearerFormat: "cyb_live_...",
        description: "Scoped API key created from Settings. The secret is returned only once.",
      },
    },
    schemas: {
      ScopeRule: {
        type: "object",
        required: ["type", "value"],
        properties: {
          id: { type: "string", format: "uuid" },
          type: { type: "string", enum: ["ALLOW_DOMAIN", "ALLOW_CIDR", "DENY_DOMAIN", "DENY_CIDR"] },
          value: { type: "string", minLength: 1, maxLength: 255, example: "*.example.com" },
          enabled: { type: "boolean", default: true },
        },
      },
      Project: {
        type: "object",
        required: ["id", "name", "scopes"],
        properties: {
          id: { type: "string", format: "uuid" },
          name: { type: "string" },
          verifiedAt: { type: ["string", "null"], format: "date-time" },
          dnsVerifiedAt: { type: ["string", "null"], format: "date-time" },
          dnsVerificationMethod: { type: "string", enum: ["none", "txt_record"] },
          scopes: { type: "array", items: { $ref: "#/components/schemas/ScopeRule" } },
          createdAt: { type: "string", format: "date-time" },
        },
      },
      ScanRequest: {
        type: "object",
        required: ["projectId", "target", "type", "authorization"],
        properties: {
          projectId: { type: "string", format: "uuid" },
          target: { type: "string", example: "example.com" },
          type: { type: "string", enum: ["DNS", "TLS_HEADERS", "WEB_SECURITY", "EMAIL_SECURITY", "RDAP_ASN", "ARCHIVE_URLS"], description: "WEB_SECURITY costs 3 credits, is passive-only, and requires fresh DNS TXT ownership verification." },
          mode: {
            type: "string",
            enum: ["PASSIVE", "ACTIVE"],
            default: "PASSIVE",
            description: "ACTIVE is default-deny and only available when the server flag, project opt-in, fresh DNS verification, scope/SSRF checks, and an explicitly registered runner all permit it.",
          },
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
        required: ["jobId", "status", "creditsReserved"],
        properties: {
          jobId: { type: "string", format: "uuid" },
          status: { type: "string", enum: ["QUEUED", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"] },
          creditsReserved: { type: "integer", minimum: 1 },
        },
      },
      ScanResource: {
          type: "object",
          required: ["id", "projectId", "target", "type", "mode", "status", "createdAt"],
          properties: {
            id: { type: "string", format: "uuid" },
            projectId: { type: "string", format: "uuid" },
            target: { type: "string" },
            type: { type: "string", enum: ["DNS", "TLS_HEADERS", "WEB_SECURITY", "EMAIL_SECURITY", "RDAP_ASN", "ARCHIVE_URLS", "FILE_SCAN"] },
            mode: { type: "string", enum: ["PASSIVE", "ACTIVE"] },
            status: { type: "string", enum: ["QUEUED", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"] },
            createdAt: { type: "string", format: "date-time" },
            completedAt: { type: ["string", "null"], format: "date-time" },
            error: { type: ["string", "null"] },
          },
      },
      ScanLog: {
        type: "object",
        required: ["id", "sequence", "timestamp", "level", "stage", "message"],
        properties: {
          id: { type: "string", format: "uuid" },
          sequence: { type: "integer" },
          timestamp: { type: "string", format: "date-time" },
          level: { type: "string", enum: ["debug", "info", "warn", "error"] },
          stage: { type: "string" },
          message: { type: "string" },
          metadata: { type: "object", additionalProperties: true },
        },
      },
      Finding: {
        type: "object",
        required: ["id", "tool", "title", "severity", "description", "remediation"],
        properties: {
          id: { type: "string", format: "uuid" },
          tool: { type: "string" },
          title: { type: "string" },
          severity: { type: "string", enum: ["info", "low", "medium", "high", "critical"] },
          location: { type: "string" },
          description: { type: "string" },
          remediation: { type: "string" },
          evidence: { type: "object", additionalProperties: true },
        },
      },
      ScanReport: {
        type: "object",
        required: ["id", "scanId", "executiveSummary", "assetBreakdown", "findings", "suggestions", "generatedAt"],
        properties: {
          id: { type: "string", format: "uuid" },
          scanId: { type: "string", format: "uuid" },
          executiveSummary: { type: "string" },
          assetBreakdown: { type: "object", additionalProperties: true },
          findings: { type: "array", items: { $ref: "#/components/schemas/Finding" } },
          suggestions: { type: "array", items: { type: "string" } },
          researcherNotes: { type: ["string", "null"] },
          generatedAt: { type: "string", format: "date-time" },
        },
      },
      ActiveScanDenied: {
        type: "object",
        required: ["error", "code", "message"],
        properties: {
          error: { type: "string", const: "ACTIVE_SCAN_DENIED" },
          code: { type: "string", enum: ["GLOBAL_DISABLED", "OUT_OF_SCOPE", "OPT_IN_REQUIRED", "DNS_UNVERIFIED", "DNS_VERIFICATION_EXPIRED"] },
          message: { type: "string" },
        },
      },
      VerifiedWebScanDenied: {
        type: "object",
        required: ["error", "code", "message"],
        properties: {
          error: { type: "string", const: "WEB_SECURITY_SCAN_DENIED" },
          code: { type: "string", enum: ["DNS_UNVERIFIED", "DNS_VERIFICATION_EXPIRED", "DNS_VERIFICATION_METHOD_UNSUPPORTED"] },
          message: { type: "string" },
        },
      },
      FileScanVerdict: {
        type: "object",
        required: ["jobId", "status", "verdict"],
        properties: {
          jobId: { type: "string", format: "uuid" },
          status: { type: "string", enum: ["RUNNING", "SUCCEEDED"] },
          verdict: { type: "string", enum: ["clean", "infected"] },
          sha256: { type: "string", pattern: "^[a-f0-9]{64}$" },
        },
      },
      Error: {
        type: "object",
        properties: {
          error: { type: "string" },
          code: { type: "string" },
          message: { type: "string" },
        },
      },
      ApiKeyCreate: {
        type: "object",
        required: ["name", "scopes"],
        properties: {
          name: { type: "string", minLength: 2, maxLength: 80 },
          scopes: { type: "array", minItems: 1, items: { type: "string", enum: API_KEY_SCOPES } },
        },
      },
      ApiKey: {
        type: "object",
        properties: {
          id: { type: "string", format: "uuid" },
          name: { type: "string" },
          keyPrefix: { type: "string" },
          scopes: { type: "array", items: { type: "string", enum: API_KEY_SCOPES } },
          lastUsedAt: { type: ["string", "null"], format: "date-time" },
          revokedAt: { type: ["string", "null"], format: "date-time" },
          createdAt: { type: "string", format: "date-time" },
        },
      },
      CreatedApiKey: {
        allOf: [
          { $ref: "#/components/schemas/ApiKey" },
          { type: "object", required: ["secret"], properties: { secret: { type: "string", example: "cyb_live_<one-time-secret>" } } },
        ],
      },
    },
  },
  paths: {
    "/v1/api-keys": {
      get: {
        tags: ["Authentication"],
        summary: "List your API keys",
        description: "Session-only. Returns key names, prefixes, scopes, last-used times, and revocation state; the secret is never returned.",
        security: [{ sessionCookie: [] }],
        responses: {
          "200": { description: "API key metadata", content: { "application/json": { schema: { type: "object", properties: { data: { type: "array", items: { $ref: "#/components/schemas/ApiKey" } } } } } } },
          "401": { description: "Session authentication required" },
        },
      },
      post: {
        tags: ["Authentication"],
        summary: "Create a scoped API key",
        description: "Session-only and same-origin. The `cyb_live_` secret is returned once; only its SHA-256 hash is stored. Up to 10 active keys per user.",
        security: [{ sessionCookie: [] }],
        requestBody: {
          required: true,
          content: { "application/json": { schema: { $ref: "#/components/schemas/ApiKeyCreate" }, example: { name: "CI integration", scopes: ["scope:read", "scans:write", "reports:read"] } } },
        },
        responses: {
          "201": { description: "Created key and one-time secret", content: { "application/json": { schema: { $ref: "#/components/schemas/CreatedApiKey" } } } },
          "409": { description: "Active API key limit reached" },
          "422": { description: "Invalid name or scopes" },
        },
      },
    },
    "/v1/api-keys/{id}": {
      delete: {
        tags: ["Authentication"],
        summary: "Revoke an API key",
        description: "Session-only, same-origin, and irreversible. Revoked keys are rejected immediately.",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: { "200": { description: "Key revoked" }, "404": { description: "Active API key not found" } },
      },
    },
    "/v1/projects": {
      get: {
        tags: ["Projects"],
        summary: "List projects owned by the authenticated user",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        responses: {
          "200": { description: "Owned projects", content: { "application/json": { schema: { type: "object", properties: { data: { type: "array", items: { $ref: "#/components/schemas/Project" } } } } } } },
          "401": { description: "Authentication required" },
        },
      },
      post: {
        tags: ["Projects"],
        summary: "Create an authorized project and initial scope",
        description: "Creates a project and its initial allow/deny rules. Domain rules, wildcard rules, and CIDR rules define which targets can be scanned.",
        security: [{ sessionCookie: [] }],
        requestBody: {
          required: true,
          content: { "application/json": { schema: {
            type: "object",
            required: ["name", "scopes"],
            properties: {
              name: { type: "string", minLength: 2, maxLength: 80 },
              scopes: { type: "array", minItems: 1, items: { $ref: "#/components/schemas/ScopeRule" } },
            },
          } } },
        },
        responses: {
          "201": { description: "Persisted project", content: { "application/json": { schema: { $ref: "#/components/schemas/Project" } } } },
          "422": { description: "Invalid project or scope rules" },
        },
      },
    },
    "/v1/projects/{id}/scopes": {
      post: {
        tags: ["Projects"],
        summary: "Replace a project's scope rules",
        description: "Replaces all allow/deny rules. This invalidates prior DNS ownership verification and disables project active-scan opt-in, so re-verify ownership before any gated scan.",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        requestBody: {
          required: true,
          content: { "application/json": { schema: { type: "array", minItems: 1, items: { $ref: "#/components/schemas/ScopeRule" } } } },
        },
        responses: { "200": { description: "Updated project scopes" }, "403": { description: "Same-origin check failed" }, "404": { description: "Project not found" }, "422": { description: "Invalid scope rules" } },
      },
    },
    "/v1/projects/{id}/verification-token": {
      post: {
        tags: ["Authorization"],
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
        tags: ["Authorization"],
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
    "/v1/projects/{id}/verify-dns": {
      post: {
        tags: ["Authorization"],
        summary: "Verify project DNS TXT ownership",
        description: "Equivalent to verify-domain. Checks the generated TXT record and records the verification timestamp and method.",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": { description: "Domain verified" },
          "401": { description: "Authentication required" },
          "409": { description: "TXT challenge missing or not yet visible" },
          "503": { description: "DNS verification service unavailable" },
        },
      },
    },
    "/v1/projects/{id}/active-scan": {
      get: {
        tags: ["Authorization"],
        summary: "Read active-scan project gate status",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": {
            description: "Current opt-in state and gate readiness",
            content: { "application/json": { schema: {
              type: "object",
              properties: {
                activeScanEnabled: { type: "boolean" },
                activeScanEnabledAt: { type: ["string", "null"], format: "date-time" },
                gates: {
                  type: "object",
                  properties: {
                    serverEnabled: { type: "boolean" },
                    dnsVerified: { type: "boolean" },
                    dnsVerificationFresh: { type: "boolean" },
                    projectOptIn: { type: "boolean" },
                    runnerRegistered: { type: "boolean" },
                  },
                },
              },
            } } },
          },
          "404": { description: "Project not found" },
        },
      },
      patch: {
        tags: ["Authorization"],
        summary: "Enable or disable active scans for a project",
        description: "Requires project ownership and explicit confirmation. Active runs additionally require the global server flag, in-scope public target, recent DNS verification, and an available registered runner.",
        security: [{ sessionCookie: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        requestBody: {
          required: true,
          content: { "application/json": { schema: {
            type: "object",
            required: ["enabled", "confirmAuthorized"],
            properties: {
              enabled: { type: "boolean" },
              confirmAuthorized: { type: "boolean", const: true },
            },
          } } },
        },
        responses: {
          "200": { description: "Project active-scan opt-in updated; activeScanEnabled is now set" },
          "403": { description: "Authorization gate denied", content: { "application/json": { schema: { $ref: "#/components/schemas/ActiveScanDenied" } } } },
          "404": { description: "Project not found" },
        },
      },
    },
    "/v1/scans/upload": {
      post: {
        tags: ["Scans"],
        summary: "Scan an uploaded file for malware",
        description: "Requires a session or an API key with scans:write, explicit authorization headers, a project ID, and an Idempotency-Key. The raw octet-stream upload is limited to 4 MiB, streamed to a private temporary directory, scanned before any further use, and deleted after scanning. Costs 1 credit. The endpoint fails closed when ClamAV is disabled or unavailable.",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        parameters: [
          { name: "X-Project-Id", in: "header", required: true, schema: { type: "string", format: "uuid" } },
          { name: "Idempotency-Key", in: "header", required: true, schema: { type: "string", minLength: 1, maxLength: 128 } },
          { name: "X-Authorization-Confirmed", in: "header", required: true, schema: { type: "string", const: "true" } },
          { name: "X-Authorization-Accepted-At", in: "header", required: true, schema: { type: "string", format: "date-time" } },
          { name: "X-File-Name", in: "header", required: false, schema: { type: "string", maxLength: 255 } },
        ],
        requestBody: {
          required: true,
          content: { "application/octet-stream": { schema: { type: "string", format: "binary" } } },
        },
        responses: {
          "200": {
            description: "Clean verdict; response includes scan job ID and SHA-256",
            content: { "application/json": { schema: { $ref: "#/components/schemas/FileScanVerdict" } } },
          },
          "401": { description: "Authentication required" },
          "402": { description: "Insufficient credits", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "422": {
            description: "MALWARE_DETECTED returns a completed infected verdict. EMPTY_UPLOAD and authorization errors return Error.",
            content: { "application/json": { schema: {
              oneOf: [
                { allOf: [{ $ref: "#/components/schemas/FileScanVerdict" }, { type: "object", properties: { error: { type: "string", const: "MALWARE_DETECTED" } } }] },
                { $ref: "#/components/schemas/Error" },
              ],
            } } },
          },
          "413": { description: "Upload exceeds 4 MiB" },
          "503": {
            description: "UPLOAD_SCANNING_DISABLED or malware scanner unavailable; no unscanned file is accepted",
            content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } },
          },
        },
      },
    },
    "/v1/scans": {
      get: {
        tags: ["Scans"],
        summary: "List scans owned by the authenticated user",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        responses: {
          "200": { description: "Persisted scans", content: { "application/json": { schema: { type: "object", properties: { data: { type: "array", items: { $ref: "#/components/schemas/ScanResource" } } } } } } },
          "401": { description: "Authentication required" },
        },
      },
      post: {
        tags: ["Scans"],
        summary: "Queue an authorized scan",
        description: "Runs DNS (1 credit), email security (1), RDAP/ASN (1), TLS/HTTP headers (2), archived URL lookup (2), or DNS TXT-verified web security posture (3). The web posture check requires fresh DNS TXT verification and is limited to DNS lookups, a TLS handshake, and one HTTPS HEAD request. Requires project scope membership, public-address validation, explicit authorization, and an Idempotency-Key. The job is asynchronous and returns 202. Active mode remains default-deny unless the server flag, project opt-in, recent DNS TXT verification, scope/SSRF checks, and a matching registered active runner all pass; denials occur before the credit hold.",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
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
            mode: "PASSIVE",
            options: { dkimSelector: "selector1" },
            authorization: { authorized: true, acceptedTermsAt: "2026-01-01T12:00:00.000Z" },
          } } },
        },
        responses: {
          "202": { description: "Durably queued scan", content: { "application/json": { schema: { $ref: "#/components/schemas/ScanAccepted" } } } },
          "402": { description: "Insufficient credits", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } },
          "403": {
            description: "Target is outside scope, active scan policy denied, or fresh DNS TXT verification is missing. Web-scan denial codes: DNS_UNVERIFIED, DNS_VERIFICATION_EXPIRED, DNS_VERIFICATION_METHOD_UNSUPPORTED.",
            content: { "application/json": { schema: { oneOf: [{ $ref: "#/components/schemas/ActiveScanDenied" }, { $ref: "#/components/schemas/VerifiedWebScanDenied" }, { $ref: "#/components/schemas/Error" }] } } },
          },
          "422": { description: "Invalid or disabled scan type, unsupported target, or invalid options" },
          "503": { description: "SCAN_WORKER_UNAVAILABLE or queue delivery failure. Retry with the same Idempotency-Key; a persisted scan may already have a credit hold." },
          "429": {
            description: "Scan launch rate limit or per-project active concurrency limit exceeded",
            headers: {
              "X-RateLimit-Limit": { schema: { type: "integer" }, description: "User launches permitted per minute." },
              "X-RateLimit-Remaining": { schema: { type: "integer" }, description: "User launches remaining in the current window." },
              "X-RateLimit-Reset": { schema: { type: "integer" }, description: "Unix timestamp when the rate-limit window resets." },
            },
          },
        },
      },
    },
    "/health": {
      get: {
        tags: ["Health"],
        summary: "Check API, scan worker, and malware scanner readiness",
        description: "Reports scan-worker and ClamAV readiness. Returns 503 when scan workers are unavailable or ClamAV is configured as enabled but cannot provide a readiness response.",
        responses: { "200": { description: "API, scan workers, and configured malware scanner are ready" }, "503": { description: "Scan worker unavailable, ClamAV unavailable, or server configuration invalid" } },
      },
    },
    "/v1/scans/{id}": {
      get: {
        tags: ["Scans"],
        summary: "Get scan status",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": { description: "Scan status and summary", content: { "application/json": { schema: { $ref: "#/components/schemas/ScanResource" } } } },
          "404": { description: "Scan not found" },
        },
      },
    },
    "/v1/scans/{id}/logs": {
      get: {
        tags: ["Reports"],
        summary: "Get persisted scan logs",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": {
            description: "Ordered scan log timeline",
            content: { "application/json": { schema: { type: "array", items: { $ref: "#/components/schemas/ScanLog" } } } },
          },
        },
      },
    },
    "/v1/scans/{id}/stream": {
      get: {
        tags: ["Reports"],
        summary: "Stream scan logs over Server-Sent Events",
        description: "Events are persisted and replayed; reconnects honor Last-Event-ID. Event names are log and complete.",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } }],
        responses: {
          "200": {
            description: "SSE stream; each log event uses event: log and a ScanLog JSON payload. Reconnect using Last-Event-ID.",
            content: { "text/event-stream": { schema: { type: "string", example: "event: log\\ndata: {\\\"id\\\":\\\"...\\\",\\\"sequence\\\":1,\\\"timestamp\\\":\\\"2026-12-18T12:00:00.000Z\\\",\\\"level\\\":\\\"info\\\",\\\"stage\\\":\\\"dns\\\",\\\"message\\\":\\\"Querying in-scope DNS records\\\"}\\n\\n" } } },
          },
        },
      },
    },
    "/v1/scans/{id}/report": {
      get: {
        tags: ["Reports"],
        summary: "Read a scan report",
        description: "Use ?format=markdown to download a Markdown report; otherwise returns JSON.",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        parameters: [
          { name: "id", in: "path", required: true, schema: { type: "string", format: "uuid" } },
          { name: "format", in: "query", required: false, schema: { type: "string", enum: ["json", "markdown"], default: "json" } },
        ],
        responses: {
          "200": {
            description: "Structured scan report. Use format=markdown for a downloadable Markdown export.",
            content: {
              "application/json": { schema: { $ref: "#/components/schemas/ScanReport" } },
              "text/markdown": { schema: { type: "string" } },
            },
          },
          "202": { description: "Report is still being generated" },
        },
      },
    },
    "/v1/findings": {
      get: {
        tags: ["Reports"],
        summary: "List findings across owned projects",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        responses: { "200": { description: "Persisted findings" } },
      },
    },
    "/v1/credits/balance": {
      get: {
        tags: ["Credits"],
        summary: "Read the current credit balance and ledger",
        security: [{ sessionCookie: [] }, { bearerAuth: [] }],
        responses: { "200": { description: "Current balance and recent ledger entries" } },
      },
    },
  },
};

fastify.get("/health", async (_request, reply) => {
  try {
    const config = loadRuntimeConfig();
    const clamavReady = await isMalwareScannerReady(config);
    const scanWorkerReady = await isScanWorkerReady();
    const ready = scanWorkerReady && (!config.CLAMAV_ENABLED || clamavReady);
    if (!ready) reply.code(503);
    return {
      ok: ready,
      service: "cyberscan-api",
      scanWorker: { ready: scanWorkerReady },
      malwareScanner: { enabled: config.CLAMAV_ENABLED, ready: clamavReady },
      timestamp: new Date().toISOString(),
    };
  } catch (error) {
    fastify.log.error({ err: error }, "Health check could not load runtime configuration");
    reply.code(503);
    return { ok: false, error: "SERVER_CONFIGURATION_INVALID" };
  }
});
fastify.get("/openapi.json", async () => openApi);
fastify.get("/docs", async (_request, reply) => {
  reply.type("text/html; charset=utf-8");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta name="color-scheme" content="dark"/>
<title>CyberScan API Documentation</title><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css"/>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; background: #0c0a09; color: #f5f5f4; font-family: Inter, ui-sans-serif, system-ui, sans-serif; }
  #swagger-ui { min-height: 100vh; }
  .swagger-ui { max-width: 1280px; margin: 0 auto; padding: 0 20px 36px; color: #e7e5e4; }
  .swagger-ui .topbar { display: none; }
  .swagger-ui .info { margin: 28px 0 24px; }
  .swagger-ui .info .title, .swagger-ui .info h1, .swagger-ui .info h2, .swagger-ui .info h3 { color: #fafaf9 !important; }
  .swagger-ui .info p, .swagger-ui .info li, .swagger-ui .markdown p, .swagger-ui .markdown li, .swagger-ui .renderedMarkdown p, .swagger-ui .renderedMarkdown li { color: #d6d3d1 !important; line-height: 1.65; }
  .swagger-ui .info a, .swagger-ui .markdown a, .swagger-ui .renderedMarkdown a { color: #fbbf24 !important; }
  .swagger-ui .info a:hover, .swagger-ui .markdown a:hover, .swagger-ui .renderedMarkdown a:hover { color: #fde68a !important; }
  .swagger-ui .info table { border-collapse: collapse; }
  .swagger-ui .info table th, .swagger-ui .info table td { padding: 8px 12px; border: 1px solid #57534e; color: #e7e5e4; }
  .swagger-ui .info table th { background: #292524; color: #fafaf9; }
  .swagger-ui .scheme-container { background: #1c1917 !important; border: 1px solid #44403c; box-shadow: none; }
  .swagger-ui .scheme-container, .swagger-ui .scheme-container label, .swagger-ui .scheme-container select { color: #f5f5f4 !important; }
  .swagger-ui .opblock-tag { color: #fafaf9 !important; border-bottom-color: #44403c; }
  .swagger-ui .opblock-tag small { color: #a8a29e !important; }
  .swagger-ui .opblock { background: #1c1917 !important; border-color: #57534e !important; box-shadow: none; }
  .swagger-ui .opblock.opblock-get, .swagger-ui .opblock.opblock-post, .swagger-ui .opblock.opblock-patch { background: #1c1917 !important; }
  .swagger-ui .opblock .opblock-summary { border-bottom-color: #44403c; }
  .swagger-ui .opblock .opblock-summary-description, .swagger-ui .opblock .opblock-summary-path, .swagger-ui .opblock .opblock-summary-path__deprecated, .swagger-ui .opblock .opblock-summary-operation-id { color: #f5f5f4 !important; }
  .swagger-ui .opblock-description-wrapper p, .swagger-ui .opblock-external-docs-wrapper p, .swagger-ui .opblock-title_normal { color: #d6d3d1 !important; }
  .swagger-ui .opblock .opblock-section-header { background: #292524 !important; box-shadow: none; }
  .swagger-ui .opblock .opblock-section-header h4, .swagger-ui .opblock .opblock-section-header label { color: #fafaf9 !important; }
  .swagger-ui table thead tr th, .swagger-ui table thead tr td { color: #fafaf9 !important; border-bottom-color: #57534e; }
  .swagger-ui table tbody tr td, .swagger-ui .response-col_status, .swagger-ui .response-col_description__inner div.markdown p { color: #e7e5e4 !important; }
  .swagger-ui .responses-wrapper, .swagger-ui .responses-inner, .swagger-ui .parameters-container { color: #e7e5e4; }
  .swagger-ui .parameter__name, .swagger-ui .parameter__type, .swagger-ui .parameter__in, .swagger-ui .response-col_links { color: #d6d3d1 !important; }
  .swagger-ui .model-title, .swagger-ui .model, .swagger-ui .prop-type, .swagger-ui .prop-format { color: #e7e5e4 !important; }
  .swagger-ui .model-toggle:after { filter: invert(1); }
  .swagger-ui .microlight, .swagger-ui .highlight-code, .swagger-ui .curl-command { background: #11100f !important; color: #f5f5f4 !important; }
  .swagger-ui .copy-to-clipboard button { background: #292524; border: 1px solid #57534e; }
  .swagger-ui input, .swagger-ui textarea, .swagger-ui select { background: #11100f !important; color: #fafaf9 !important; border-color: #78716c !important; }
  .swagger-ui input::placeholder, .swagger-ui textarea::placeholder { color: #a8a29e !important; }
  .swagger-ui .btn { color: #f5f5f4 !important; border-color: #78716c !important; background: #292524; }
  .swagger-ui .btn:hover { background: #44403c; }
  .swagger-ui .btn.authorize { color: #11100f !important; border-color: #f59e0b !important; background: #fbbf24; }
  .swagger-ui .btn.authorize:hover { background: #fde68a; }
  .swagger-ui .dialog-ux .modal-ux { background: #1c1917; border: 1px solid #57534e; }
  .swagger-ui .dialog-ux .modal-ux-header h3, .swagger-ui .dialog-ux .modal-ux-content, .swagger-ui .dialog-ux .modal-ux-content h4, .swagger-ui .dialog-ux .modal-ux-content p, .swagger-ui .dialog-ux .modal-ux-content label { color: #f5f5f4 !important; }
  @media (max-width: 640px) { .swagger-ui { padding: 0 12px 24px; } .swagger-ui .info { margin-top: 20px; } .swagger-ui .info table { display: block; overflow-x: auto; } }
</style></head>
<body><div id="swagger-ui"></div><script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script><script>
SwaggerUIBundle({
  url: 'openapi.json',
  dom_id: '#swagger-ui',
  deepLinking: true,
  persistAuthorization: true,
  withCredentials: true,
  displayRequestDuration: true,
  filter: true,
  docExpansion: 'list',
  defaultModelsExpandDepth: 1,
  layout: 'BaseLayout'
});
</script></body></html>`;
});
