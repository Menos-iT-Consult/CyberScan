import { randomBytes, randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { createApiKeyCredentials, getRequiredApiKeyScope, hashApiKey, parseBearerApiKey } from "@cyberscan/api/api-keys";
import { getAuth, prisma } from "@cyberscan/api/auth";
import { createDomainVerificationChallenge, verifyDomainTxtRecord } from "@cyberscan/api/domain-verification";
import { loadRuntimeConfig } from "@cyberscan/core/config";
import { ActiveScanDeniedError, assertActiveScanAuthorized } from "@cyberscan/core/policy/activeScanGate";
import { assertVerifiedWebScanAllowed, VerifiedWebScanDeniedError } from "@cyberscan/core/policy/verifiedWebScanGate";
import {
  EmptyMalwareUploadError,
  MalwareScanError,
  MalwareScannerUnavailableError,
  MalwareUploadTooLargeError,
  scanUploadedStream,
} from "@cyberscan/core/security/malwareScanner";
import { consumeScanLaunchLimit, enqueueScan, isScanWorkerReady, publishScanLog, subscribeToScanLogs } from "@cyberscan/api/queue";
import { getScanCost } from "@cyberscan/api/scan-cost";
import { assertPublicResolution, normalizeTarget, validateScope } from "@cyberscan/api/scope";
import { getActiveToolRunner, hasActiveToolRunners } from "@cyberscan/api/runners/active";
import { apiKeyCreateSchema, createProjectSchema, createScanSchema } from "@cyberscan/shared";
import { toNodeHandler, fromNodeHeaders } from "better-auth/node";
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";

const PUBLIC_READ_ONLY_PATHS = new Set(["/health", "/docs", "/openapi.json"]);
const MAX_BODY_BYTES = 1024 * 1024;
const MAX_ACTIVE_API_KEYS = 10;
let authHandler: ReturnType<typeof toNodeHandler> | undefined;

function getNodeAuthHandler() {
  authHandler ??= toNodeHandler(getAuth().handler);
  return authHandler;
}

export const config = {
  api: {
    bodyParser: false,
  },
  maxDuration: 300,
};

async function readJsonBody(req: NextApiRequest): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > MAX_BODY_BYTES) throw new Error("Request body exceeds the allowed size.");
    chunks.push(buffer);
  }
  if (chunks.length === 0) return undefined;
  return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
}

function sendError(res: NextApiResponse, status: number, error: string, message: string) {
  if (res.headersSent) return;
  res.status(status).json({ error, message });
}

function sendPersistedQueueError(res: NextApiResponse, scanId: string) {
  if (res.headersSent) return;
  res.status(503).json({
    error: "QUEUE_UNAVAILABLE",
    code: "QUEUE_UNAVAILABLE",
    message: "The scan and credit hold were saved, but queue delivery failed. Retry with the same Idempotency-Key.",
    jobId: scanId,
  });
}

type AuthenticatedSession = {
  user: { id: string };
  authType: "session" | "apiKey";
};

async function getAuthenticatedSession(req: NextApiRequest, res: NextApiResponse): Promise<AuthenticatedSession | null> {
  const bearer = parseBearerApiKey(req.headers.authorization);
  if (bearer.kind === "invalid") {
    sendError(res, 401, "INVALID_API_KEY", "Provide a valid CyberScan API key using the Bearer authorization scheme.");
    return null;
  }
  if (bearer.kind === "key") {
    const requiredScope = getRequiredApiKeyScope(req.url?.replace(/^\/api(?=\/|\?|$)/, "").split("?", 1)[0] ?? "/", req.method ?? "GET");
    if (!requiredScope) {
      sendError(res, 403, "API_KEY_SCOPE_REQUIRED", "API keys cannot access this operation.");
      return null;
    }
    const key = await prisma.apiKey.findUnique({
      where: { keyHash: hashApiKey(bearer.secret) },
      select: { id: true, userId: true, scopes: true, revokedAt: true },
    });
    if (!key || key.revokedAt) {
      sendError(res, 401, "INVALID_API_KEY", "The API key is invalid or has been revoked.");
      return null;
    }
    const scopes = Array.isArray(key.scopes) ? key.scopes : [];
    if (!scopes.includes(requiredScope)) {
      sendError(res, 403, "API_KEY_SCOPE_DENIED", `This API key requires the ${requiredScope} scope.`);
      return null;
    }
    const used = await prisma.apiKey.updateMany({
      where: { id: key.id, revokedAt: null },
      data: { lastUsedAt: new Date() },
    });
    if (used.count !== 1) {
      sendError(res, 401, "INVALID_API_KEY", "The API key is invalid or has been revoked.");
      return null;
    }
    return { user: { id: key.userId }, authType: "apiKey" };
  }

  const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
  return session ? { user: { id: session.user.id }, authType: "session" } : null;
}

function hasSameOrigin(req: NextApiRequest): boolean {
  const origin = req.headers.origin;
  const hostHeader = req.headers["x-forwarded-host"] ?? req.headers.host;
  const protoHeader = req.headers["x-forwarded-proto"];
  const host = Array.isArray(hostHeader) ? hostHeader[0] : hostHeader?.split(",")[0]?.trim();
  const protocol = Array.isArray(protoHeader) ? protoHeader[0] : protoHeader?.split(",")[0]?.trim();
  if (!origin || !host) return false;
  try {
    const requestOrigin = new URL(origin);
    const expectedOrigin = new URL(`${protocol ?? (process.env.VERCEL ? "https" : "http")}://${host}`);
    return requestOrigin.origin === expectedOrigin.origin;
  } catch {
    return false;
  }
}

function isFinalScanStatus(status: string): boolean {
  return status === "SUCCEEDED" || status === "FAILED" || status === "CANCELLED";
}

async function publishLatestScanLog(scanId: string): Promise<void> {
  try {
    const log = await prisma.scanLog.findFirst({ where: { scanId }, orderBy: { sequence: "desc" } });
    if (log) await publishScanLog(scanId, log);
  } catch (error) {
    console.error(`Could not load persisted scan log ${scanId} for publishing`, error);
  }
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const originalUrl = req.url ?? "/";
  const apiUrl = originalUrl.replace(/^\/api(?=\/|\?|$)/, "") || "/";
  const pathname = apiUrl.split("?", 1)[0];

  if (pathname === "/auth" || pathname.startsWith("/auth/")) {
    await getNodeAuthHandler()(req, res);
    return;
  }

  if (pathname === "/v1/api-keys") {
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to manage API keys.");
      return;
    }
    if (req.method === "GET") {
      const keys = await prisma.apiKey.findMany({
        where: { userId: session.user.id },
        select: { id: true, name: true, keyPrefix: true, scopes: true, lastUsedAt: true, revokedAt: true, createdAt: true },
        orderBy: { createdAt: "desc" },
      });
      res.status(200).json({ data: keys });
      return;
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "GET, POST");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET or POST to manage API keys.");
      return;
    }
    if (!hasSameOrigin(req)) {
      sendError(res, 403, "ORIGIN_REJECTED", "API-key changes must originate from this site.");
      return;
    }
    let body: unknown;
    try {
      body = await readJsonBody(req);
    } catch (error) {
      sendError(res, error instanceof SyntaxError ? 400 : 413, "INVALID_BODY", error instanceof Error ? error.message : "Invalid JSON request body.");
      return;
    }
    const parsed = apiKeyCreateSchema.safeParse(body);
    if (!parsed.success) {
      res.status(422).json({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
      return;
    }
    const credentials = createApiKeyCredentials();
    const key = await prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw`SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtext(${session.user.id}))`;
      const activeKeyCount = await transaction.apiKey.count({ where: { userId: session.user.id, revokedAt: null } });
      if (activeKeyCount >= MAX_ACTIVE_API_KEYS) return null;
      const createdKey = await transaction.apiKey.create({
        data: {
          userId: session.user.id,
          name: parsed.data.name,
          keyPrefix: credentials.keyPrefix,
          keyHash: credentials.keyHash,
          scopes: parsed.data.scopes,
        },
        select: { id: true, name: true, keyPrefix: true, scopes: true, createdAt: true },
      });
      await transaction.auditLog.create({
        data: {
          userId: session.user.id,
          action: "api_key.created",
          targetId: createdKey.id,
          metadata: { keyPrefix: createdKey.keyPrefix, scopes: parsed.data.scopes },
        },
      });
      return createdKey;
    });
    if (!key) {
      sendError(res, 409, "API_KEY_LIMIT_REACHED", `You may have at most ${MAX_ACTIVE_API_KEYS} active API keys.`);
      return;
    }
    res.status(201).json({ ...key, secret: credentials.secret });
    return;
  }

  const apiKeyRevokeMatch = pathname.match(/^\/v1\/api-keys\/([0-9a-f-]+)$/i);
  if (apiKeyRevokeMatch) {
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to revoke API keys.");
      return;
    }
    if (req.method !== "DELETE") {
      res.setHeader("Allow", "DELETE");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use DELETE to revoke an API key.");
      return;
    }
    if (!hasSameOrigin(req)) {
      sendError(res, 403, "ORIGIN_REJECTED", "API-key changes must originate from this site.");
      return;
    }
    const keyId = apiKeyRevokeMatch[1];
    const revokedAt = new Date();
    const result = await prisma.$transaction(async (transaction) => {
      const revoked = await transaction.apiKey.updateMany({
        where: { id: keyId, userId: session.user.id, revokedAt: null },
        data: { revokedAt },
      });
      if (revoked.count !== 1) return false;
      await transaction.auditLog.create({
        data: { userId: session.user.id, action: "api_key.revoked", targetId: keyId },
      });
      return true;
    });
    if (!result) {
      sendError(res, 404, "NOT_FOUND", "Active API key not found.");
      return;
    }
    res.status(200).json({ id: keyId, revokedAt: revokedAt.toISOString() });
    return;
  }

  if (pathname === "/v1/projects") {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to access your projects.");
      return;
    }

    if (req.method === "GET") {
      const projects = await prisma.project.findMany({
        where: { userId: session.user.id },
        select: { id: true, name: true, verifiedAt: true, dnsVerifiedAt: true, dnsVerificationMethod: true, scopes: true, createdAt: true },
        orderBy: { createdAt: "desc" },
      });
      res.status(200).json({ data: projects });
      return;
    }

    if (req.method === "POST") {
      if (!hasSameOrigin(req)) {
        sendError(res, 403, "ORIGIN_REJECTED", "Project changes must originate from this site.");
        return;
      }
      let body: unknown;
      try {
        body = await readJsonBody(req);
      } catch (error) {
        sendError(res, error instanceof SyntaxError ? 400 : 413, "INVALID_BODY", error instanceof Error ? error.message : "Invalid JSON request body.");
        return;
      }
      const parsed = createProjectSchema.safeParse(body);
      if (!parsed.success) {
        res.status(422).json({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
        return;
      }
      const project = await prisma.$transaction(async (transaction) => {
        const createdProject = await transaction.project.create({
          data: {
            userId: session.user.id,
            name: parsed.data.name,
            verificationToken: randomBytes(32).toString("hex"),
            scopes: {
              create: parsed.data.scopes.map(({ type, value, enabled }) => ({ type, value, enabled })),
            },
          },
          include: { scopes: true },
        });
        await transaction.auditLog.create({
          data: { userId: session.user.id, action: "project.created", targetId: createdProject.id },
        });
        return createdProject;
      });
      res.status(201).json({
        id: project.id,
        name: project.name,
        verifiedAt: project.verifiedAt,
        scopes: project.scopes,
      });
      return;
    }

    res.setHeader("Allow", "GET, POST");
    sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET or POST for this endpoint.");
    return;
  }

  const verificationTokenMatch = pathname.match(/^\/v1\/projects\/([^/]+)\/verification-token$/);
  if (verificationTokenMatch) {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to manage domain verification.");
      return;
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "POST");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use POST to create a DNS verification challenge.");
      return;
    }
    if (!hasSameOrigin(req)) {
      sendError(res, 403, "ORIGIN_REJECTED", "Domain verification requests must originate from this site.");
      return;
    }
    const projectId = verificationTokenMatch[1];
    const initialProject = await prisma.project.findFirst({
      where: { id: projectId, userId: session.user.id },
      include: { scopes: true },
    });
    if (!initialProject) {
      sendError(res, 404, "NOT_FOUND", "Project not found.");
      return;
    }
    if (initialProject.dnsVerifiedAt) {
      sendError(res, 409, "ALREADY_VERIFIED", "This project is already DNS verified.");
      return;
    }
    if (!createDomainVerificationChallenge(initialProject.scopes, "validation-only")) {
      sendError(res, 422, "DOMAIN_SCOPE_REQUIRED", "Add an exact domain allow rule before requesting DNS verification.");
      return;
    }
    const newToken = randomBytes(32).toString("hex");
    const token = initialProject.verificationToken ?? newToken;
    if (!initialProject.verificationToken) {
      await prisma.$transaction(async (transaction) => {
        const updated = await transaction.project.updateMany({
          where: { id: projectId, userId: session.user.id, verificationToken: null, dnsVerifiedAt: null },
          data: { verificationToken: token },
        });
        if (updated.count > 0) {
          await transaction.auditLog.create({
            data: { userId: session.user.id, action: "project.verification_token_created", targetId: projectId },
          });
        }
      });
    }
    const project = await prisma.project.findFirst({
      where: { id: projectId, userId: session.user.id },
      include: { scopes: true },
    });
    if (!project || project.dnsVerifiedAt || !project.verificationToken) {
      sendError(res, 409, "VERIFICATION_STATE_CHANGED", "Project verification state changed. Reload and try again.");
      return;
    }
    const challenge = createDomainVerificationChallenge(project.scopes, project.verificationToken);
    if (!challenge) {
      sendError(res, 422, "DOMAIN_SCOPE_REQUIRED", "Add an exact domain allow rule before requesting DNS verification.");
      return;
    }
    res.status(200).json(challenge);
    return;
  }

  const verifyDomainMatch = pathname.match(/^\/v1\/projects\/([^/]+)\/verify-(?:domain|dns)$/);
  if (verifyDomainMatch) {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to verify domain ownership.");
      return;
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "POST");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use POST to verify domain ownership.");
      return;
    }
    if (!hasSameOrigin(req)) {
      sendError(res, 403, "ORIGIN_REJECTED", "Domain verification requests must originate from this site.");
      return;
    }
    const projectId = verifyDomainMatch[1];
    const project = await prisma.project.findFirst({
      where: { id: projectId, userId: session.user.id },
      include: { scopes: true },
    });
    if (!project) {
      sendError(res, 404, "NOT_FOUND", "Project not found.");
      return;
    }
    if (project.dnsVerifiedAt) {
      res.status(200).json({ verified: true, verifiedAt: project.dnsVerifiedAt.toISOString(), method: project.dnsVerificationMethod });
      return;
    }
    if (!project.verificationToken) {
      sendError(res, 409, "VERIFICATION_CHALLENGE_REQUIRED", "Create a DNS TXT challenge before verifying ownership.");
      return;
    }
    const challenge = createDomainVerificationChallenge(project.scopes, project.verificationToken);
    if (!challenge) {
      sendError(res, 422, "DOMAIN_SCOPE_REQUIRED", "Add an exact domain allow rule before verifying ownership.");
      return;
    }
    let verified: boolean;
    try {
      verified = await verifyDomainTxtRecord(challenge);
    } catch (error) {
      console.error("Could not check project ownership TXT record", error);
      sendError(res, 503, "DNS_VERIFICATION_UNAVAILABLE", "Could not check the DNS TXT record. Try again shortly.");
      return;
    }
    if (!verified) {
      sendError(res, 409, "DNS_VERIFICATION_PENDING", `TXT record not found at ${challenge.recordName}, or its value does not match.`);
      return;
    }
    const verifiedAt = new Date();
    const updated = await prisma.$transaction(async (transaction) => {
      const result = await transaction.project.updateMany({
        where: {
          id: projectId,
          userId: session.user.id,
          verifiedAt: null,
          dnsVerifiedAt: null,
          verificationToken: project.verificationToken,
        },
        data: { verifiedAt, dnsVerifiedAt: verifiedAt, dnsVerificationMethod: "txt_record" },
      });
      if (result.count > 0) {
        await transaction.auditLog.create({
          data: { userId: session.user.id, action: "project.domain_verified", targetId: projectId, metadata: { method: "txt_record" } },
        });
      }
      return result.count;
    });
    if (updated === 0) {
      const currentProject = await prisma.project.findFirst({
        where: { id: projectId, userId: session.user.id },
        select: { verifiedAt: true, dnsVerifiedAt: true, dnsVerificationMethod: true },
      });
      if (!currentProject?.dnsVerifiedAt) {
        sendError(res, 409, "VERIFICATION_STATE_CHANGED", "Project scope changed during verification. Request a new DNS challenge.");
        return;
      }
      res.status(200).json({ verified: true, verifiedAt: currentProject.dnsVerifiedAt.toISOString(), method: currentProject.dnsVerificationMethod });
      return;
    }
    res.status(200).json({ verified: true, verifiedAt: verifiedAt.toISOString(), method: "txt_record" });
    return;
  }

  const scopesMatch = pathname.match(/^\/v1\/projects\/([^/]+)\/scopes$/);
  if (scopesMatch) {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to modify project scopes.");
      return;
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "POST");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use POST to replace project scope rules.");
      return;
    }
    if (!hasSameOrigin(req)) {
      sendError(res, 403, "ORIGIN_REJECTED", "Scope changes must originate from this site.");
      return;
    }
    const projectId = scopesMatch[1];
    const project = await prisma.project.findFirst({ where: { id: projectId, userId: session.user.id } });
    if (!project) {
      sendError(res, 404, "NOT_FOUND", "Project not found.");
      return;
    }
    let body: unknown;
    try {
      body = await readJsonBody(req);
    } catch (error) {
      sendError(res, error instanceof SyntaxError ? 400 : 413, "INVALID_BODY", error instanceof Error ? error.message : "Invalid JSON request body.");
      return;
    }
    const parsed = createProjectSchema.shape.scopes.safeParse(body);
    if (!parsed.success) {
      res.status(422).json({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
      return;
    }
    const updatedProject = await prisma.$transaction(async (transaction) => {
      await transaction.scopeRule.deleteMany({ where: { projectId } });
      const updatedProject = await transaction.project.update({
        where: { id: projectId },
        data: {
          verifiedAt: null,
          dnsVerifiedAt: null,
          dnsVerificationMethod: "none",
          activeScanEnabled: false,
          activeScanEnabledAt: null,
          activeScanEnabledBy: null,
          verificationToken: randomBytes(32).toString("hex"),
          scopes: {
            create: parsed.data.map(({ type, value, enabled }) => ({ type, value, enabled })),
          },
        },
        include: { scopes: true },
      });
      await transaction.auditLog.create({
        data: { userId: session.user.id, action: "scope.changed", targetId: projectId },
      });
      return updatedProject;
    });
    res.status(200).json({
      id: updatedProject.id,
      name: updatedProject.name,
      verifiedAt: updatedProject.verifiedAt,
      scopes: updatedProject.scopes,
    });
    return;
  }

  const activeScanMatch = pathname.match(/^\/v1\/projects\/([^/]+)\/active-scan$/);
  if (activeScanMatch) {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to manage project scan settings.");
      return;
    }
    const projectId = activeScanMatch[1];
    if (req.method === "GET") {
      const project = await prisma.project.findFirst({
        where: { id: projectId, userId: session.user.id },
        select: { activeScanEnabled: true, activeScanEnabledAt: true, dnsVerifiedAt: true, dnsVerificationMethod: true },
      });
      if (!project) {
        sendError(res, 404, "NOT_FOUND", "Project not found.");
        return;
      }
      let config;
      try {
        config = loadRuntimeConfig();
      } catch (error) {
        console.error("Active scan runtime configuration is invalid", error);
        sendError(res, 503, "SERVER_CONFIGURATION_INVALID", "Active scan policy is temporarily unavailable.");
        return;
      }
      const dnsVerified = Boolean(project.dnsVerifiedAt && project.dnsVerificationMethod === "txt_record");
      const dnsAgeMs = project.dnsVerifiedAt ? Date.now() - project.dnsVerifiedAt.getTime() : Number.POSITIVE_INFINITY;
      const dnsFresh = dnsVerified && dnsAgeMs >= 0
        && dnsAgeMs <= config.DNS_VERIFY_MAX_AGE_HOURS * 60 * 60 * 1000;
      res.status(200).json({
        activeScanEnabled: project.activeScanEnabled,
        activeScanEnabledAt: project.activeScanEnabledAt,
        gates: {
          serverEnabled: config.ALLOW_ACTIVE_SCANNERS,
          dnsVerified,
          dnsVerificationFresh: dnsFresh,
          projectOptIn: project.activeScanEnabled,
          runnerRegistered: hasActiveToolRunners(),
        },
      });
      return;
    }
    if (req.method !== "PATCH") {
      res.setHeader("Allow", "GET, PATCH");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET or PATCH for active-scan settings.");
      return;
    }
    if (!hasSameOrigin(req)) {
      sendError(res, 403, "ORIGIN_REJECTED", "Project settings must originate from this site.");
      return;
    }
    const project = await prisma.project.findFirst({
      where: { id: projectId, userId: session.user.id },
      select: { id: true, activeScanEnabled: true, dnsVerifiedAt: true },
    });
    if (!project) {
      sendError(res, 404, "NOT_FOUND", "Project not found.");
      return;
    }
    let body: unknown;
    try {
      body = await readJsonBody(req);
    } catch (error) {
      sendError(res, error instanceof SyntaxError ? 400 : 413, "INVALID_BODY", error instanceof Error ? error.message : "Invalid JSON request body.");
      return;
    }
    const parsed = z.object({ enabled: z.boolean(), confirmAuthorized: z.literal(true) }).strict().safeParse(body);
    if (!parsed.success) {
      res.status(422).json({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
      return;
    }
    if (parsed.data.enabled) {
      let policy;
      try {
        policy = loadRuntimeConfig();
        assertActiveScanAuthorized({
          env: policy,
          scopeValidation: { inScope: true, ssrfChecksPassed: true },
          project: { activeScanEnabled: true, dnsVerifiedAt: project.dnsVerifiedAt },
        });
      } catch (error) {
        if (error instanceof ActiveScanDeniedError) {
          res.status(403).json({ error: "ACTIVE_SCAN_DENIED", code: error.reason, message: error.message });
          return;
        }
        console.error("Active scan policy configuration is invalid", error);
        sendError(res, 503, "SERVER_CONFIGURATION_INVALID", "Active scan policy is temporarily unavailable.");
        return;
      }
    }
    const now = new Date();
    const updated = await prisma.$transaction(async (transaction) => {
      const nextState = {
        activeScanEnabled: parsed.data.enabled,
        activeScanEnabledAt: parsed.data.enabled ? now : null,
        activeScanEnabledBy: parsed.data.enabled ? session.user.id : null,
      };
      const updatedProject = await transaction.project.update({
        where: { id: projectId },
        data: nextState,
        select: { activeScanEnabled: true, activeScanEnabledAt: true },
      });
      await transaction.auditLog.create({
        data: {
          userId: session.user.id,
          action: parsed.data.enabled ? "project.active_scan_enabled" : "project.active_scan_disabled",
          targetId: projectId,
          metadata: { confirmedAuthorized: true },
        },
      });
      return updatedProject;
    });
    res.status(200).json(updated);
    return;
  }

  if (pathname === "/v1/credits/balance") {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to view your credit balance.");
      return;
    }
    if (req.method !== "GET") {
      res.setHeader("Allow", "GET");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET for this endpoint.");
      return;
    }
    await prisma.creditLedger.createMany({
      data: [{
        userId: session.user.id,
        delta: 100,
        reason: "starter_grant",
        referenceId: "starter",
        idempotencyKey: `starter-grant:${session.user.id}`,
      }],
      skipDuplicates: true,
    });
    const [balance, ledger] = await Promise.all([
      prisma.creditLedger.aggregate({ where: { userId: session.user.id }, _sum: { delta: true } }),
      prisma.creditLedger.findMany({
        where: { userId: session.user.id },
        orderBy: { createdAt: "desc" },
        take: 100,
      }),
    ]);
    res.status(200).json({ balance: balance._sum.delta ?? 0, ledger });
    return;
  }

  if (pathname === "/v1/scans/upload") {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to scan an uploaded file.");
      return;
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "POST");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use POST to scan an uploaded file.");
      return;
    }
    if (session.authType !== "apiKey" && !hasSameOrigin(req)) {
      sendError(res, 403, "ORIGIN_REJECTED", "File scans must originate from this site.");
      return;
    }
    const rawContentType = req.headers["content-type"];
    const contentType = (Array.isArray(rawContentType) ? rawContentType[0] : rawContentType)?.split(";")[0]?.trim().toLowerCase();
    if (contentType !== "application/octet-stream") {
      sendError(res, 415, "UNSUPPORTED_MEDIA_TYPE", "Upload the file body as application/octet-stream.");
      return;
    }
    const projectId = req.headers["x-project-id"];
    const idempotencyKey = req.headers["idempotency-key"];
    const authorizationHeader = req.headers["x-authorization-confirmed"];
    const authorization = Array.isArray(authorizationHeader) ? authorizationHeader[0] : authorizationHeader;
    const acceptedAt = req.headers["x-authorization-accepted-at"];
    const filenameHeader = req.headers["x-file-name"];
    const projectIdValue = Array.isArray(projectId) ? projectId[0] : projectId;
    const idempotencyValue = Array.isArray(idempotencyKey) ? idempotencyKey[0] : idempotencyKey;
    const acceptedAtValue = Array.isArray(acceptedAt) ? acceptedAt[0] : acceptedAt;
    const filenameValue = Array.isArray(filenameHeader) ? filenameHeader[0] : filenameHeader;
    if (!projectIdValue || !/^[0-9a-f-]{36}$/i.test(projectIdValue)) {
      sendError(res, 422, "INVALID_PROJECT", "Provide a valid X-Project-Id header.");
      return;
    }
    if (!idempotencyValue || !/^[A-Za-z0-9._:-]{1,128}$/.test(idempotencyValue)) {
      sendError(res, 400, "IDEMPOTENCY_KEY_REQUIRED", "Provide a valid Idempotency-Key header.");
      return;
    }
    if (authorization !== "true" || !acceptedAtValue || !Number.isFinite(Date.parse(acceptedAtValue))) {
      sendError(res, 422, "AUTHORIZATION_REQUIRED", "Confirm authorization and provide X-Authorization-Accepted-At.");
      return;
    }

    let runtimeConfig;
    try {
      runtimeConfig = loadRuntimeConfig();
    } catch (error) {
      console.error("Malware scanner runtime configuration is invalid", error);
      sendError(res, 503, "MALWARE_SCANNER_UNAVAILABLE", "Upload scanning is temporarily unavailable.");
      return;
    }
    if (!runtimeConfig.CLAMAV_ENABLED) {
      sendError(res, 503, "UPLOAD_SCANNING_DISABLED", "Uploads are rejected because malware scanning is disabled.");
      return;
    }
    const project = await prisma.project.findFirst({
      where: { id: projectIdValue, userId: session.user.id },
      select: { id: true },
    });
    if (!project) {
      sendError(res, 404, "NOT_FOUND", "Project not found.");
      return;
    }

    const holdIdempotencyKey = `file-scan-hold:${session.user.id}:${idempotencyValue}`;
    const scanId = randomUUID();
    let reservation: { kind: "created"; scanId: string } | { kind: "existing"; scanId: string; status: string; verdict?: string } | { kind: "conflict" } | { kind: "insufficient" };
    try {
      reservation = await prisma.$transaction(async (transaction) => {
        await transaction.$queryRaw<Array<{ locked: number }>>`
          SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtext(${session.user.id}))
        `;
        const existingHold = await transaction.creditLedger.findUnique({
          where: { idempotencyKey: holdIdempotencyKey },
        });
        if (existingHold) {
          const existingScan = existingHold.referenceId
            ? await transaction.scan.findFirst({
              where: { id: existingHold.referenceId, projectId: project.id, project: { userId: session.user.id } },
              include: { results: { where: { kind: "FILE_SCAN" }, take: 1 }, },
            })
            : null;
          if (!existingScan) return { kind: "conflict" as const };
          const result = existingScan.results[0]?.payload as { verdict?: string } | undefined;
          return {
            kind: "existing" as const,
            scanId: existingScan.id,
            status: existingScan.status,
            ...(result?.verdict ? { verdict: result.verdict } : {}),
          };
        }
        await transaction.creditLedger.createMany({
          data: [{
            userId: session.user.id,
            delta: 100,
            reason: "starter_grant",
            referenceId: "starter",
            idempotencyKey: `starter-grant:${session.user.id}`,
          }],
          skipDuplicates: true,
        });
        const balance = await transaction.creditLedger.aggregate({
          where: { userId: session.user.id },
          _sum: { delta: true },
        });
        if ((balance._sum.delta ?? 0) < 1) return { kind: "insufficient" as const };
        await transaction.scan.create({
          data: {
            id: scanId,
            projectId: project.id,
            target: "file-upload:pending",
            type: "FILE_SCAN",
            mode: "PASSIVE",
            status: "RUNNING",
            authorizedAt: new Date(acceptedAtValue),
            holdId: holdIdempotencyKey,
            logs: {
              create: {
                level: "info",
                stage: "malware-screen",
                message: "Upload accepted for ClamAV malware screening",
                metadata: { credits: 1 },
              },
            },
          },
        });
        await transaction.creditLedger.create({
          data: {
            userId: session.user.id,
            delta: -1,
            reason: "scan_hold",
            referenceId: scanId,
            idempotencyKey: holdIdempotencyKey,
          },
        });
        await transaction.auditLog.create({
          data: {
            userId: session.user.id,
            action: "file_scan.started",
            targetId: scanId,
            metadata: { projectId: project.id, credits: 1 },
          },
        });
        return { kind: "created" as const, scanId };
      });
    } catch (error) {
      console.error("Could not reserve credits for file scan", error);
      sendError(res, 503, "SCAN_PERSISTENCE_FAILED", "The file scan could not be saved.");
      return;
    }
    if (reservation.kind === "conflict") {
      req.resume();
      sendError(res, 409, "IDEMPOTENCY_KEY_REUSED", "This Idempotency-Key belongs to a different or unavailable file scan.");
      return;
    }
    if (reservation.kind === "insufficient") {
      req.resume();
      sendError(res, 402, "INSUFFICIENT_CREDITS", "Your credit balance is too low for a file scan.");
      return;
    }
    if (reservation.kind === "existing") {
      req.resume();
      if (reservation.verdict === "infected") {
        res.status(422).json({ error: "MALWARE_DETECTED", jobId: reservation.scanId, verdict: "infected" });
      } else if (reservation.verdict === "clean") {
        res.status(200).json({ jobId: reservation.scanId, status: "SUCCEEDED", verdict: "clean" });
      } else if (reservation.status === "QUEUED" || reservation.status === "RUNNING") {
        res.status(202).json({ jobId: reservation.scanId, status: reservation.status });
      } else {
        res.status(503).json({ error: "PREVIOUS_SCAN_FAILED", jobId: reservation.scanId, status: reservation.status });
      }
      return;
    }

    await publishLatestScanLog(scanId);
    try {
      const result = await scanUploadedStream(
        req,
        filenameValue ?? "upload",
        runtimeConfig,
        { maxBytes: 4 * 1024 * 1024 },
      );
      const finding = result.verdict === "infected"
        ? {
          id: randomUUID(),
          tool: "FILE_SCAN",
          title: "Malware signature detected",
          severity: "critical",
          location: result.filename,
          description: "ClamAV identified a known malicious signature in the uploaded file.",
          remediation: "Quarantine and delete the upload. Do not extract or execute it; review the source and rotate any credentials it may contain.",
          evidence: { sha256: result.sha256 },
        }
        : null;
      const summary = result.verdict === "infected"
        ? "Malware was detected in the uploaded file; it was not retained."
        : "ClamAV found no known malware signatures in the uploaded file.";
      await prisma.$transaction(async (transaction) => {
        await transaction.scanResult.create({
          data: {
            scanId,
            kind: "FILE_SCAN",
            payload: { verdict: result.verdict, filename: result.filename, size: result.size, sha256: result.sha256 },
          },
        });
        if (finding) await transaction.finding.create({ data: { ...finding, scanId } });
        await transaction.scanReport.create({
          data: {
            scanId,
            executiveSummary: summary,
            assetBreakdown: { filename: result.filename, size: result.size, sha256: result.sha256 },
            suggestions: finding ? [finding.remediation] : [],
            researcherNotes: "The temporary upload was deleted after malware screening.",
            generatedAt: new Date(),
          },
        });
        await transaction.scan.update({
          where: { id: scanId },
          data: { target: `file-sha256:${result.sha256}`, status: "SUCCEEDED", completedAt: new Date() },
        });
        await transaction.creditLedger.createMany({
          data: [{
            userId: session.user.id,
            delta: 0,
            reason: "scan_settlement",
            referenceId: scanId,
            idempotencyKey: `scan-settlement:${scanId}`,
          }],
          skipDuplicates: true,
        });
        await transaction.scanLog.create({
          data: {
            scanId,
            level: result.verdict === "infected" ? "error" : "info",
            stage: "malware-screen",
            message: result.verdict === "infected" ? "Malware detected; temporary upload deleted" : "No known malware signature detected; temporary upload deleted",
            metadata: { verdict: result.verdict, sha256: result.sha256, size: result.size },
          },
        });
        await transaction.auditLog.create({
          data: {
            userId: session.user.id,
            action: result.verdict === "infected" ? "file_scan.infected" : "file_scan.clean",
            targetId: scanId,
            metadata: { sha256: result.sha256, size: result.size, filename: result.filename },
          },
        });
      });
      await publishLatestScanLog(scanId);
      if (finding) {
        res.status(422).json({ error: "MALWARE_DETECTED", jobId: scanId, status: "SUCCEEDED", verdict: "infected", sha256: result.sha256 });
      } else {
        res.status(200).json({ jobId: scanId, status: "SUCCEEDED", verdict: "clean", sha256: result.sha256 });
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : "Malware scan failed.";
      try {
        await prisma.$transaction(async (transaction) => {
          const hold = await transaction.creditLedger.findUnique({ where: { idempotencyKey: holdIdempotencyKey } });
          if (hold && hold.delta < 0) {
            await transaction.creditLedger.createMany({
              data: [{
                userId: session.user.id,
                delta: Math.abs(hold.delta),
                reason: "scan_refund",
                referenceId: scanId,
                idempotencyKey: `scan-refund:${scanId}`,
              }],
              skipDuplicates: true,
            });
          }
          await transaction.scan.updateMany({
            where: { id: scanId, status: "RUNNING" },
            data: { status: "FAILED", completedAt: new Date(), error: message.slice(0, 1000) },
          });
          await transaction.scanLog.create({
            data: { scanId, level: "error", stage: "malware-screen", message: "Upload rejected because malware scanning could not complete" },
          });
          await transaction.auditLog.create({
            data: { userId: session.user.id, action: "file_scan.failed", targetId: scanId },
          });
        });
        await publishLatestScanLog(scanId);
      } catch (persistenceError) {
        console.error(`Could not finalize failed file scan ${scanId}`, persistenceError);
      }
      if (error instanceof MalwareUploadTooLargeError) {
        sendError(res, 413, "UPLOAD_TOO_LARGE", message);
      } else if (error instanceof EmptyMalwareUploadError) {
        sendError(res, 422, "EMPTY_UPLOAD", message);
      } else if (error instanceof MalwareScannerUnavailableError) {
        sendError(res, 503, "UPLOAD_SCANNING_DISABLED", message);
      } else if (error instanceof MalwareScanError) {
        console.error(`ClamAV screening failed for ${scanId}`, error);
        sendError(res, 503, "MALWARE_SCANNER_UNAVAILABLE", "The upload was rejected because ClamAV did not return a reliable verdict.");
      } else {
        console.error(`Could not persist file scan ${scanId}`, error);
        sendError(res, 503, "SCAN_PERSISTENCE_FAILED", "The upload was rejected because its scan result could not be saved.");
      }
    }
    return;
  }

  if (pathname === "/v1/scans") {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to access scans.");
      return;
    }
    if (req.method === "GET") {
      const scans = await prisma.scan.findMany({
        where: { project: { userId: session.user.id } },
        include: { project: { select: { name: true } }, report: { select: { executiveSummary: true } } },
        orderBy: { createdAt: "desc" },
        take: 100,
      });
      res.status(200).json({ data: scans });
      return;
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "GET, POST");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET or POST for this endpoint.");
      return;
    }
    if (process.env.VERCEL === "1" && process.env.VERCEL_ENV !== "production") {
      sendError(res, 503, "WORKER_UNAVAILABLE", "Passive scans run only on production deployments; Vercel Daemons are not available in previews or vercel dev.");
      return;
    }
    if (session.authType !== "apiKey" && !hasSameOrigin(req)) {
      sendError(res, 403, "ORIGIN_REJECTED", "Scan requests must originate from this site.");
      return;
    }
    let body: unknown;
    try {
      body = await readJsonBody(req);
    } catch (error) {
      sendError(res, error instanceof SyntaxError ? 400 : 413, "INVALID_BODY", error instanceof Error ? error.message : "Invalid JSON request body.");
      return;
    }
    const parsed = createScanSchema.safeParse(body);
    if (!parsed.success) {
      res.status(422).json({ error: "VALIDATION_ERROR", details: parsed.error.flatten() });
      return;
    }
    const credits = getScanCost(parsed.data.type);
    if (credits === null) {
      sendError(res, 422, "UNSUPPORTED_SCAN_TYPE", "This passive scan type is not enabled.");
      return;
    }
    const target = normalizeTarget(parsed.data.target);
    if (!target) {
      sendError(res, 422, "INVALID_TARGET", "Enter a valid domain or IP address.");
      return;
    }
    if ((parsed.data.type === "EMAIL_SECURITY" || parsed.data.type === "ARCHIVE_URLS") && isIP(target) !== 0) {
      sendError(res, 422, "DOMAIN_REQUIRED", "This tool requires a domain name, not an IP address.");
      return;
    }
    if (parsed.data.type === "WEB_SECURITY" && isIP(target) !== 0) {
      sendError(res, 422, "DOMAIN_REQUIRED", "Verified web security checks require a domain name, not an IP address.");
      return;
    }
    if (parsed.data.type === "WEB_SECURITY" && parsed.data.mode !== "PASSIVE") {
      sendError(res, 422, "PASSIVE_MODE_REQUIRED", "Verified web security checks use passive, read-only requests only.");
      return;
    }
    const rawIdempotencyKey = req.headers["idempotency-key"];
    const clientIdempotencyKey = Array.isArray(rawIdempotencyKey) ? rawIdempotencyKey[0] : rawIdempotencyKey;
    if (!clientIdempotencyKey || !/^[A-Za-z0-9._:-]{1,128}$/.test(clientIdempotencyKey)) {
      sendError(res, 400, "IDEMPOTENCY_KEY_REQUIRED", "Provide a valid Idempotency-Key header.");
      return;
    }
    const holdIdempotencyKey = `scan-hold:${session.user.id}:${clientIdempotencyKey}`;
    const project = await prisma.project.findFirst({
      where: { id: parsed.data.projectId, userId: session.user.id },
      include: { scopes: true },
    });
    if (!project) {
      sendError(res, 404, "NOT_FOUND", "Project not found.");
      return;
    }
    let activeScanConcurrencyLimit: number | null = null;
    const scope = validateScope(target, project.scopes);
    if (!scope.allowed) {
      if (parsed.data.mode === "ACTIVE") {
        res.status(403).json({ error: "ACTIVE_SCAN_DENIED", code: "OUT_OF_SCOPE", message: scope.reason });
      } else {
        sendError(res, 403, "OUT_OF_SCOPE", scope.reason);
      }
      return;
    }
    try {
      await assertPublicResolution(target);
    } catch (error) {
      if (parsed.data.mode === "ACTIVE") {
        res.status(403).json({
          error: "ACTIVE_SCAN_DENIED",
          code: "OUT_OF_SCOPE",
          message: error instanceof Error ? error.message : "Target did not pass public-address checks.",
        });
      } else {
        sendError(res, 403, "TARGET_BLOCKED", error instanceof Error ? error.message : "Target did not pass public-address checks.");
      }
      return;
    }
    if (parsed.data.type === "WEB_SECURITY") {
      try {
        const policy = loadRuntimeConfig();
        assertVerifiedWebScanAllowed({
          project: {
            dnsVerifiedAt: project.dnsVerifiedAt,
            dnsVerificationMethod: project.dnsVerificationMethod,
          },
          maxAgeHours: policy.DNS_VERIFY_MAX_AGE_HOURS,
        });
      } catch (error) {
        if (error instanceof VerifiedWebScanDeniedError) {
          res.status(403).json({ error: "WEB_SECURITY_SCAN_DENIED", code: error.reason, message: error.message });
          return;
        }
        console.error("Could not evaluate verified web scan policy", error);
        sendError(res, 503, "WEB_SECURITY_POLICY_UNAVAILABLE", "DNS verification policy is temporarily unavailable.");
        return;
      }
    }
    if (parsed.data.mode === "ACTIVE") {
      let policy;
      try {
        policy = loadRuntimeConfig();
        assertActiveScanAuthorized({
          env: policy,
          scopeValidation: { inScope: true, ssrfChecksPassed: true },
          project: { activeScanEnabled: project.activeScanEnabled, dnsVerifiedAt: project.dnsVerifiedAt },
        });
      } catch (error) {
        if (error instanceof ActiveScanDeniedError) {
          res.status(403).json({ error: "ACTIVE_SCAN_DENIED", code: error.reason, message: error.message });
          return;
        }
        console.error("Could not evaluate active scan policy", error);
        sendError(res, 503, "ACTIVE_SCAN_POLICY_UNAVAILABLE", "Active scan policy is temporarily unavailable.");
        return;
      }
      const activeScanCount = await prisma.scan.count({
        where: { projectId: project.id, mode: "ACTIVE", status: { in: ["QUEUED", "RUNNING"] } },
      });
      if (activeScanCount >= policy.ACTIVE_SCAN_MAX_CONCURRENCY_PER_PROJECT) {
        sendError(res, 429, "ACTIVE_SCAN_CONCURRENCY_LIMIT", "This project has reached its active scan concurrency limit.");
        return;
      }
      activeScanConcurrencyLimit = policy.ACTIVE_SCAN_MAX_CONCURRENCY_PER_PROJECT;
      if (!getActiveToolRunner(parsed.data.type)) {
        sendError(res, 422, "ACTIVE_RUNNER_UNAVAILABLE", "No active scanner is registered. No scan was created or charged.");
        return;
      }
    }
    try {
      if (!(await isScanWorkerReady())) {
        sendError(res, 503, "SCAN_WORKER_UNAVAILABLE", "Scan workers are not ready; no credits were reserved. Try again when the worker service is healthy.");
        return;
      }
    } catch (error) {
      console.error("Could not check scan worker readiness", error);
      sendError(res, 503, "SCAN_WORKER_UNAVAILABLE", "Scan worker readiness could not be verified; no credits were reserved.");
      return;
    }
    const priorHold = await prisma.creditLedger.findUnique({
      where: { idempotencyKey: holdIdempotencyKey },
    });
    if (priorHold) {
      const priorScan = priorHold.referenceId
        ? await prisma.scan.findFirst({
          where: { id: priorHold.referenceId, project: { userId: session.user.id } },
          select: { id: true, projectId: true, target: true, type: true, mode: true, status: true, options: true },
        })
        : null;
      if (!priorScan || priorScan.projectId !== project.id || priorScan.target !== target || priorScan.type !== parsed.data.type || priorScan.mode !== parsed.data.mode
        || JSON.stringify(priorScan.options ?? {}) !== JSON.stringify(parsed.data.options ?? {})) {
        sendError(res, 409, "IDEMPOTENCY_KEY_REUSED", "This Idempotency-Key was already used for a different scan request.");
        return;
      }
      if (priorScan.status === "QUEUED") {
        try {
          await enqueueScan(priorScan.id, priorScan.mode === "ACTIVE" ? "active" : "passive");
        } catch (error) {
          console.error(`Could not re-enqueue persisted scan ${priorScan.id}`, error);
          sendPersistedQueueError(res, priorScan.id);
          return;
        }
      }
      res.status(202).json({ jobId: priorScan.id, status: priorScan.status, creditsReserved: credits });
      return;
    }
    let launchLimit: { allowed: boolean; remaining: number };
    try {
      launchLimit = await consumeScanLaunchLimit(session.user.id, target);
    } catch (error) {
      console.error("Could not check scan launch rate limit", error);
      sendError(res, 503, "QUEUE_UNAVAILABLE", "Scan queue is unavailable; no scan was created.");
      return;
    }
    res.setHeader("X-RateLimit-Limit", "5");
    res.setHeader("X-RateLimit-Remaining", String(launchLimit.remaining));
    res.setHeader("X-RateLimit-Reset", String(Math.ceil((Date.now() + 60_000) / 1000)));
    if (!launchLimit.allowed) {
      sendError(res, 429, "RATE_LIMITED", "Limit scan launches to five per user per minute and one per target every 30 seconds.");
      return;
    }

    const proposedScanId = randomUUID();
    try {
      const reservation = await prisma.$transaction(async (transaction) => {
        await transaction.$queryRaw<Array<{ locked: number }>>`
          SELECT 1 AS locked FROM pg_advisory_xact_lock(hashtext(${session.user.id}))
        `;
        const existingHold = await transaction.creditLedger.findUnique({
          where: { idempotencyKey: holdIdempotencyKey },
        });
        if (existingHold) {
          if (existingHold.referenceId) {
            const existingScan = await transaction.scan.findFirst({
              where: { id: existingHold.referenceId, project: { userId: session.user.id } },
              select: { projectId: true, target: true, type: true, mode: true, options: true, status: true },
            });
            if (existingScan?.projectId === project.id && existingScan.target === target && existingScan.type === parsed.data.type && existingScan.mode === parsed.data.mode
              && JSON.stringify(existingScan.options ?? {}) === JSON.stringify(parsed.data.options ?? {})) {
              return { kind: "existing" as const, scanId: existingHold.referenceId, status: existingScan.status };
            }
          }
          return { kind: "conflict" as const };
        }
        if (parsed.data.mode === "ACTIVE" && activeScanConcurrencyLimit !== null) {
          const activeCount = await transaction.scan.count({
            where: { projectId: project.id, mode: "ACTIVE", status: { in: ["QUEUED", "RUNNING"] } },
          });
          if (activeCount >= activeScanConcurrencyLimit) return { kind: "concurrency" as const };
        }
        await transaction.creditLedger.createMany({
          data: [{
            userId: session.user.id,
            delta: 100,
            reason: "starter_grant",
            referenceId: "starter",
            idempotencyKey: `starter-grant:${session.user.id}`,
          }],
          skipDuplicates: true,
        });
        const balance = await transaction.creditLedger.aggregate({
          where: { userId: session.user.id },
          _sum: { delta: true },
        });
        if ((balance._sum.delta ?? 0) < credits) return { kind: "insufficient" as const };

        await transaction.scan.create({
          data: {
            id: proposedScanId,
            projectId: project.id,
            target,
            type: parsed.data.type,
            mode: parsed.data.mode,
            authorizedAt: new Date(parsed.data.authorization.acceptedTermsAt),
            holdId: holdIdempotencyKey,
            ...(parsed.data.options ? { options: parsed.data.options } : {}),
            logs: {
              create: {
                level: "info",
                stage: "queued",
                message: "Authorized scan request accepted; credits reserved",
                metadata: { credits },
              },
            },
          },
        });
        await transaction.creditLedger.create({
          data: {
            userId: session.user.id,
            delta: -credits,
            reason: "scan_hold",
            referenceId: proposedScanId,
            idempotencyKey: holdIdempotencyKey,
          },
        });
        await transaction.auditLog.create({
          data: {
            userId: session.user.id,
            action: "scan.launched",
            targetId: proposedScanId,
            metadata: { projectId: project.id, target, type: parsed.data.type, credits },
          },
        });
        return { kind: "created" as const, scanId: proposedScanId };
      });
      if (reservation.kind === "conflict") {
        sendError(res, 409, "IDEMPOTENCY_KEY_REUSED", "This Idempotency-Key was already used for a different scan request.");
        return;
      }
      if (reservation.kind === "insufficient") {
        sendError(res, 402, "INSUFFICIENT_CREDITS", "Your credit balance is too low for this scan.");
        return;
      }
      if (reservation.kind === "concurrency") {
        sendError(res, 429, "ACTIVE_SCAN_CONCURRENCY_LIMIT", "This project has reached its active scan concurrency limit.");
        return;
      }
      if (reservation.kind === "existing") {
        if (reservation.status === "QUEUED") {
          try {
            await enqueueScan(reservation.scanId, parsed.data.mode === "ACTIVE" ? "active" : "passive");
          } catch (error) {
            console.error(`Could not re-enqueue persisted scan ${reservation.scanId}`, error);
            sendPersistedQueueError(res, reservation.scanId);
            return;
          }
        }
        res.status(202).json({ jobId: reservation.scanId, status: reservation.status, creditsReserved: credits });
        return;
      }
      const scanId = reservation.scanId;
      try {
        await enqueueScan(scanId, parsed.data.mode === "ACTIVE" ? "active" : "passive");
      } catch (error) {
        console.error(`Scan ${scanId} was persisted but could not be queued immediately`, error);
        sendPersistedQueueError(res, scanId);
        return;
      }
      res.status(202).json({ jobId: scanId, status: "QUEUED", creditsReserved: credits });
      return;
    } catch (error) {
      console.error("Could not persist scan launch", error);
      sendError(res, 503, "SCAN_PERSISTENCE_FAILED", "The scan could not be saved; no charge was applied.");
      return;
    }
  }

  const scanMatch = pathname.match(/^\/v1\/scans\/([0-9a-f-]+)(?:\/(report|logs|stream))?$/i);
  if (scanMatch) {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to access this scan.");
      return;
    }
    const scanId = scanMatch[1];
    const subresource = scanMatch[2];
    const scan = await prisma.scan.findFirst({
      where: { id: scanId, project: { userId: session.user.id } },
      include: { project: { select: { name: true } } },
    });
    if (!scan) {
      sendError(res, 404, "NOT_FOUND", "Scan not found.");
      return;
    }

    if (subresource === "stream") {
      if (req.method !== "GET") {
        res.setHeader("Allow", "GET");
        sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET for this endpoint.");
        return;
      }
      const rawLastEventId = req.headers["last-event-id"];
      let lastSequence = Number(Array.isArray(rawLastEventId) ? rawLastEventId[0] : rawLastEventId ?? 0);
      if (!Number.isSafeInteger(lastSequence) || lastSequence < 0) lastSequence = 0;
      let subscriber: Awaited<ReturnType<typeof subscribeToScanLogs>> | undefined;
      try {
        subscriber = await subscribeToScanLogs(scanId);
      } catch (error) {
        console.error(`Could not subscribe to live logs for scan ${scanId}; database replay remains active`, error);
      }
      res.statusCode = 200;
      res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
      res.setHeader("Cache-Control", "no-cache, no-transform");
      res.setHeader("Connection", "keep-alive");
      res.setHeader("X-Accel-Buffering", "no");
      res.flushHeaders();
      res.write("retry: 2000\n\n");
      let closed = false;
      let replaying = true;
      const pendingEvents: unknown[] = [];
      const writeLogEvent = (entry: { sequence: number } & Record<string, unknown>) => {
        if (entry.sequence <= lastSequence) return;
        lastSequence = entry.sequence;
        res.write(`id: ${entry.sequence}\nevent: log\ndata: ${JSON.stringify(entry)}\n\n`);
      };
      subscriber?.on("message", (_channel, message) => {
        try {
          const entry = JSON.parse(message) as { sequence: number } & Record<string, unknown>;
          if (!Number.isSafeInteger(entry.sequence) || entry.sequence <= lastSequence) return;
          if (replaying) pendingEvents.push(entry);
          else writeLogEvent(entry);
        } catch (error) {
          console.error(`Received invalid live log event for scan ${scanId}`, error);
        }
      });
      subscriber?.on("error", (error) => console.error(`Scan log subscriber error for ${scanId}`, error));
      res.once("close", () => { closed = true; });
      const startedAt = Date.now();
      let lastHeartbeat = Date.now();
      try {
        while (!closed && Date.now() - startedAt < 240_000) {
          const logs = await prisma.scanLog.findMany({
            where: { scanId, sequence: { gt: lastSequence } },
            orderBy: { sequence: "asc" },
            take: 100,
          });
          for (const log of logs) {
            writeLogEvent({
              id: log.id,
              sequence: log.sequence,
              timestamp: log.timestamp.toISOString(),
              level: log.level,
              stage: log.stage,
              message: log.message,
              ...(log.metadata ? { metadata: log.metadata } : {}),
            });
          }
          if (replaying) {
            replaying = false;
            pendingEvents.sort((left, right) => Number((left as { sequence: number }).sequence) - Number((right as { sequence: number }).sequence));
            for (const event of pendingEvents) writeLogEvent(event as { sequence: number } & Record<string, unknown>);
            pendingEvents.length = 0;
          }
          const current = await prisma.scan.findUnique({ where: { id: scanId }, select: { status: true } });
          if (current && isFinalScanStatus(current.status) && logs.length < 100) {
            const remainingLogs = await prisma.scanLog.findMany({
              where: { scanId, sequence: { gt: lastSequence } },
              orderBy: { sequence: "asc" },
              take: 1,
            });
            if (remainingLogs.length === 0) {
              res.write("event: complete\ndata: {}\n\n");
              res.end();
              return;
            }
          }
          if (Date.now() - lastHeartbeat >= 15_000) {
            res.write(": heartbeat\n\n");
            lastHeartbeat = Date.now();
          }
          await new Promise((resolve) => setTimeout(resolve, 1000));
        }
      } finally {
        if (subscriber) await subscriber.quit();
      }
      if (!res.writableEnded) res.end();
      return;
    }

    if (req.method !== "GET") {
      res.setHeader("Allow", "GET");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET for this endpoint.");
      return;
    }
    if (subresource === "logs") {
      const logs = await prisma.scanLog.findMany({
        where: { scanId },
        orderBy: { sequence: "asc" },
      });
      res.status(200).json({ data: logs });
      return;
    }
    if (subresource === "report") {
      const report = await prisma.scanReport.findUnique({
        where: { scanId },
        include: { scan: { include: { findings: true } } },
      });
      if (!report) {
        res.status(202).json({ status: scan.status, message: "The report is not ready yet." });
        return;
      }
      const output = {
        id: report.id,
        scanId,
        executiveSummary: report.executiveSummary,
        assetBreakdown: report.assetBreakdown,
        findings: report.scan.findings,
        suggestions: report.suggestions,
        researcherNotes: report.researcherNotes,
        generatedAt: report.generatedAt.toISOString(),
      };
      if (req.query.format === "markdown") {
        res.setHeader("Content-Type", "text/markdown; charset=utf-8");
        res.setHeader("Content-Disposition", `attachment; filename="scan-${scanId}.md"`);
        res.status(200).send([
          `# Scan report: ${scan.target}`,
          "",
          `Generated: ${report.generatedAt.toISOString()}`,
          "",
          "## Executive summary",
          report.executiveSummary,
          "",
          "## Findings",
          ...report.scan.findings.flatMap((finding) => [
            `### ${finding.title} (${finding.severity})`,
            "",
            finding.description,
            "",
            `**Remediation:** ${finding.remediation}`,
            ...(finding.location ? [`**Location:** ${finding.location}`] : []),
            ...(finding.evidence ? [`**Evidence:** \`${JSON.stringify(finding.evidence)}\``] : []),
            "",
          ]),
          "## Tool results",
          "",
          "```json",
          JSON.stringify(report.assetBreakdown, null, 2),
          "```",
          "",
          "## Suggestions",
          ...(Array.isArray(report.suggestions)
            ? report.suggestions.filter((suggestion): suggestion is string => typeof suggestion === "string").map((suggestion) => `- ${suggestion}`)
            : []),
          "",
        ].join("\n"));
        return;
      }
      if (req.query.format === "json") {
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.setHeader("Content-Disposition", `attachment; filename="scan-${scanId}.json"`);
      }
      res.status(200).json(output);
      return;
    }
    res.status(200).json(scan);
    return;
  }

  if (pathname === "/v1/findings") {
    const session = await getAuthenticatedSession(req, res);
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to view findings.");
      return;
    }
    if (req.method !== "GET") {
      res.setHeader("Allow", "GET");
      sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET for this endpoint.");
      return;
    }
    const findings = await prisma.finding.findMany({
      where: { scan: { project: { userId: session.user.id } } },
      orderBy: { createdAt: "desc" },
      take: 100,
    });
    const total = await prisma.finding.count({ where: { scan: { project: { userId: session.user.id } } } });
    res.status(200).json({ data: findings, total });
    return;
  }

  if ((req.method !== "GET" && req.method !== "HEAD") || !PUBLIC_READ_ONLY_PATHS.has(pathname)) {
    res.status(503).json({
      error: "API_UNAVAILABLE",
      message: "This API operation is not enabled for this deployment.",
    });
    return;
  }

  req.url = apiUrl;
  const { fastify } = await import("@cyberscan/api");
  await fastify.ready();
  fastify.routing(req, res);
}
