import Fastify from "fastify";
import cors from "@fastify/cors";
import rateLimit from "@fastify/rate-limit";
import swagger from "@fastify/swagger";
import { randomBytes, randomUUID, createHash, createHmac } from "node:crypto";
import { Queue, Worker } from "bullmq";
import { Redis } from "ioredis";
import { createProjectSchema, createScanSchema, createWebhookSchema, apiKeyCreateSchema, type ScanLog } from "@cyberscan/shared";
import { validateScope, normalizeTarget, assertPublicResolution, type ScopeRule } from "./scope.js";
import { runPassiveRecon } from "./recon.js";
import { buildReport } from "./report.js";

const fastify = Fastify({ logger: true });
await fastify.register(cors, { origin: process.env.WEB_ORIGIN ?? true });
await fastify.register(rateLimit, {
  max: 60,
  timeWindow: "1 minute",
  global: true,
  addHeaders: { "x-ratelimit-limit": true, "x-ratelimit-remaining": true, "x-ratelimit-reset": true },
});

await fastify.register(swagger, {
  openapi: {
    openapi: "3.1.0",
    info: { title: "CyberScan API", version: "1.0.0", description: "Authorized passive cybersecurity reconnaissance API." },
    components: { securitySchemes: { bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "API key" } } },
  },
});

type Project = { id: string; name: string; verifiedAt: string | null; scopes: ScopeRule[]; createdAt: string };
type Scan = {
  id: string; projectId: string; target: string; type: string; status: "QUEUED" | "RUNNING" | "SUCCEEDED" | "FAILED";
  credits: number; createdAt: string; startedAt?: string; completedAt?: string; results: Array<{ kind: string; payload: Record<string, unknown> }>;
  report?: ReturnType<typeof buildReport>; logs: ScanLog[];
};

const projects = new Map<string, Project>();
const scans = new Map<string, Scan>();
const webhooks = new Map<string, { id: string; url: string; secret: string; events: string[]; deliveries: unknown[] }>();
const apiKeys = new Map<string, { id: string; name: string; prefix: string; hash: string; scopes: string[]; revokedAt: string | null }>();
const ledger = [
  { id: randomUUID(), delta: 100, reason: "+grant", referenceId: "starter-monthly", idempotencyKey: "starter-grant-demo", createdAt: new Date().toISOString() },
];
const auditLogs: Array<{ id: string; action: string; targetId?: string; metadata?: unknown; createdAt: string }> = [];

let redis: Redis | null = null;
let queue: Queue | null = null;
if (process.env.REDIS_URL) {
  redis = new Redis(process.env.REDIS_URL, { maxRetriesPerRequest: null });
  queue = new Queue("cyberscan-recon", { connection: redis });
  if (process.env.VERCEL !== "1") {
    new Worker("cyberscan-recon", async (job) => executeScan(job.data.scanId), { connection: redis, concurrency: 5 }).on("error", (error) => fastify.log.error(error));
  }
}

async function addLog(scan: Scan, level: ScanLog["level"], stage: string, message: string, metadata?: Record<string, unknown>) {
  const entry: ScanLog = { timestamp: new Date().toISOString(), level, stage, message, ...(metadata ? { metadata } : {}) };
  scan.logs.push(entry);
  if (redis) await redis.publish(`scan:${scan.id}:logs`, JSON.stringify(entry));
}

async function executeScan(scanId: string) {
  const scan = scans.get(scanId);
  if (!scan) return;
  scan.status = "RUNNING";
  scan.startedAt = new Date().toISOString();
  await addLog(scan, "info", "scope", "Scope guard and DNS resolution checks started");
  try {
    const project = projects.get(scan.projectId);
    if (!project) throw new Error("Project not found");
    const scope = validateScope(scan.target, project.scopes);
    if (!scope.allowed) throw new Error(scope.reason);
    await assertPublicResolution(normalizeTarget(scan.target) ?? scan.target);
    await addLog(scan, "info", "recon", `Running passive ${scan.type} reconnaissance`, { target: scan.target });
    scan.results = await runPassiveRecon(normalizeTarget(scan.target) ?? scan.target, scan.type);
    await addLog(scan, "info", "report", "Generating structured scan report");
    scan.report = buildReport(scan.id, scan.target, scan.results);
    scan.status = "SUCCEEDED";
    scan.completedAt = new Date().toISOString();
    await addLog(scan, "info", "complete", "Scan completed successfully", { findings: scan.report.findings.length });
  } catch (error) {
    scan.status = "FAILED";
    scan.completedAt = new Date().toISOString();
    await addLog(scan, "error", "failure", error instanceof Error ? error.message : "Internal worker failure");
  }
}

fastify.get("/health", async () => ({ ok: true, service: "cyberscan-api", timestamp: new Date().toISOString() }));
fastify.get("/openapi.json", async () => fastify.swagger());

fastify.get("/docs", async (_request, reply) => {
  reply.type("text/html");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>CyberScan API Documentation</title><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css"/>
<style>body{margin:0;background:#090d16}.swagger-ui{max-width:1180px;margin:auto}.swagger-ui .topbar{display:none}.swagger-ui .info .title,.swagger-ui .scheme-container,.swagger-ui .opblock-tag,.swagger-ui .opblock-description-wrapper p{color:#e5e7eb}.swagger-ui .scheme-container{background:#111827;border:1px solid #1f2937}</style></head>
<body><div id="swagger-ui"></div><script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script><script>SwaggerUIBundle({url:'/openapi.json',dom_id:'#swagger-ui',deepLinking:true,persistAuthorization:true,layout:'BaseLayout'});</script></body></html>`;
});

fastify.post("/v1/projects", async (request, reply) => {
  const parsed = createProjectSchema.safeParse(request.body);
  if (!parsed.success) return reply.code(422).send({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
  const project: Project = {
    id: randomUUID(), name: parsed.data.name, verifiedAt: null,
    scopes: parsed.data.scopes.map((scope) => ({ ...scope, id: scope.id ?? randomUUID() })),
    createdAt: new Date().toISOString(),
  };
  projects.set(project.id, project);
  auditLogs.push({ id: randomUUID(), action: "project.created", targetId: project.id, createdAt: new Date().toISOString() });
  return reply.code(201).send(project);
});

fastify.get("/v1/projects", async () => ({ data: [...projects.values()] }));

fastify.post("/v1/projects/:id/scopes", async (request, reply) => {
  const { id } = request.params as { id: string };
  const project = projects.get(id);
  if (!project) return reply.code(404).send({ error: "NOT_FOUND", message: "Project not found" });
  const parsed = createProjectSchema.shape.scopes.safeParse(request.body);
  if (!parsed.success) return reply.code(422).send({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
  project.scopes = parsed.data;
  auditLogs.push({ id: randomUUID(), action: "scope.changed", targetId: id, createdAt: new Date().toISOString() });
  return project;
});

fastify.post("/v1/projects/:id/verify-dns", async (request, reply) => {
  const { id } = request.params as { id: string };
  const project = projects.get(id);
  if (!project) return reply.code(404).send({ error: "NOT_FOUND", message: "Project not found" });
  const token = `cyberscan-verify=${randomBytes(16).toString("hex")}`;
  project.scopes = project.scopes;
  return reply.code(202).send({ token, instruction: `Publish this value in a TXT record for the scope domain, then call the verification endpoint again.` });
});

fastify.post("/v1/scans", async (request, reply) => {
  const parsed = createScanSchema.safeParse(request.body);
  if (!parsed.success) return reply.code(422).send({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
  const project = projects.get(parsed.data.projectId);
  if (!project) return reply.code(404).send({ error: "NOT_FOUND", message: "Project not found" });
  if (parsed.data.type === "DEEP" && !project.verifiedAt) {
    return reply.code(403).send({ error: "DNS_VERIFICATION_REQUIRED", message: "Deep scans require verified domain ownership" });
  }
  const scope = validateScope(parsed.data.target, project.scopes);
  if (!scope.allowed) return reply.code(403).send({ error: "OUT_OF_SCOPE", message: scope.reason });
  const credits = parsed.data.type === "DNS" ? 1 : parsed.data.type === "TLS_HEADERS" ? 2 : 5;
  const holdKey = `hold:${randomUUID()}`;
  ledger.push({ id: randomUUID(), delta: -credits, reason: "-scan_hold", referenceId: holdKey, idempotencyKey: holdKey, createdAt: new Date().toISOString() });
  const scan: Scan = {
    id: randomUUID(), projectId: project.id, target: normalizeTarget(parsed.data.target) ?? parsed.data.target,
    type: parsed.data.type, status: "QUEUED", credits, createdAt: new Date().toISOString(), results: [],
    logs: [{ timestamp: new Date().toISOString(), level: "info", stage: "queued", message: "Authorized scan accepted and held for credits", metadata: { credits } }],
  };
  scans.set(scan.id, scan);
  auditLogs.push({ id: randomUUID(), action: "scan.launched", targetId: scan.id, metadata: { target: scan.target, type: scan.type }, createdAt: new Date().toISOString() });
  if (queue) await queue.add("scan", { scanId: scan.id }, { jobId: scan.id, attempts: 3, backoff: { type: "exponential", delay: 2000 } });
  else void executeScan(scan.id);
  return reply.code(202).send({ jobId: scan.id, status: scan.status, creditHold: credits });
});

fastify.get("/v1/scans", async () => ({ data: [...scans.values()].map(({ logs, results, report, ...scan }) => scan) }));
fastify.get("/v1/scans/:id", async (request, reply) => {
  const scan = scans.get((request.params as { id: string }).id);
  if (!scan) return reply.code(404).send({ error: "NOT_FOUND", message: "Scan not found" });
  const { logs, ...rest } = scan;
  return rest;
});

fastify.get("/v1/scans/:id/stream", async (request, reply) => {
  const scan = scans.get((request.params as { id: string }).id);
  if (!scan) return reply.code(404).send({ error: "NOT_FOUND", message: "Scan not found" });
  reply.raw.setHeader("Content-Type", "text/event-stream");
  reply.raw.setHeader("Cache-Control", "no-cache, no-transform");
  reply.raw.setHeader("Connection", "keep-alive");
  reply.raw.flushHeaders();
  const send = (entry: ScanLog) => reply.raw.write(`event: log\ndata: ${JSON.stringify(entry)}\n\n`);
  scan.logs.forEach(send);
  const heartbeat = setInterval(() => reply.raw.write(": heartbeat\n\n"), 15000);
  let subscriber: Redis | null = null;
  if (redis) {
    subscriber = redis.duplicate();
    await subscriber.subscribe(`scan:${scan.id}:logs`);
    subscriber.on("message", (_channel, message) => reply.raw.write(`event: log\ndata: ${message}\n\n`));
  }
  const close = () => { clearInterval(heartbeat); void subscriber?.quit(); };
  reply.raw.on("close", close);
  if (scan.status === "SUCCEEDED" || scan.status === "FAILED") clearInterval(heartbeat);
  return reply;
});

fastify.get("/v1/scans/:id/report", async (request, reply) => {
  const scan = scans.get((request.params as { id: string }).id);
  if (!scan) return reply.code(404).send({ error: "NOT_FOUND", message: "Scan not found" });
  if (!scan.report) return reply.code(202).send({ status: scan.status, message: "Report is not ready" });
  return scan.report;
});

fastify.get("/v1/findings", async () => ({
  data: [...scans.values()].flatMap((scan) => scan.report?.findings ?? []),
}));

fastify.get("/v1/credits/balance", async () => ({
  balance: ledger.reduce((sum, entry) => sum + entry.delta, 0),
  ledger,
}));

fastify.post("/v1/api-keys", async (request, reply) => {
  const parsed = apiKeyCreateSchema.safeParse(request.body);
  if (!parsed.success) return reply.code(422).send({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
  const secret = `cyb_live_${randomBytes(24).toString("hex")}`;
  const key = { id: randomUUID(), name: parsed.data.name, prefix: secret.slice(0, 16), hash: createHash("sha256").update(secret).digest("hex"), scopes: parsed.data.scopes, revokedAt: null };
  apiKeys.set(key.id, key);
  auditLogs.push({ id: randomUUID(), action: "api_key.created", targetId: key.id, createdAt: new Date().toISOString() });
  return reply.code(201).send({ id: key.id, name: key.name, prefix: key.prefix, secret, scopes: key.scopes, warning: "Store this secret securely; it will not be shown again." });
});

fastify.post("/v1/webhooks", async (request, reply) => {
  const parsed = createWebhookSchema.safeParse(request.body);
  if (!parsed.success) return reply.code(422).send({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
  const secret = randomBytes(32).toString("hex");
  const webhook = { id: randomUUID(), url: parsed.data.url, secret, events: parsed.data.events, deliveries: [] };
  webhooks.set(webhook.id, webhook);
  auditLogs.push({ id: randomUUID(), action: "webhook.created", targetId: webhook.id, createdAt: new Date().toISOString() });
  return reply.code(201).send({ id: webhook.id, url: webhook.url, secret, events: webhook.events });
});

fastify.post("/v1/webhooks/:id/test", async (request, reply) => {
  const webhook = webhooks.get((request.params as { id: string }).id);
  if (!webhook) return reply.code(404).send({ error: "NOT_FOUND", message: "Webhook not found" });
  const payload = JSON.stringify({ event: "scan.completed", test: true, timestamp: new Date().toISOString() });
  const signature = createHmac("sha256", webhook.secret).update(payload).digest("hex");
  try {
    const response = await fetch(webhook.url, { method: "POST", headers: { "Content-Type": "application/json", "X-CyberScan-Signature": `sha256=${signature}` }, body: payload, signal: AbortSignal.timeout(8000) });
    return { delivered: response.ok, statusCode: response.status };
  } catch (error) {
    return reply.code(502).send({ delivered: false, message: error instanceof Error ? error.message : "Delivery failed" });
  }
});

fastify.get("/v1/audit", async () => ({ data: auditLogs }));

const port = Number(process.env.API_PORT ?? 4000);
await fastify.listen({ port, host: "0.0.0.0" });
