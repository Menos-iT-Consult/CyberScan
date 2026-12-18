import { randomBytes, randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { getAuth, prisma } from "@cyberscan/api/auth";
import { createDomainVerificationChallenge, verifyDomainTxtRecord } from "@cyberscan/api/domain-verification";
import { consumeScanLaunchLimit, getScanQueue, subscribeToScanLogs } from "@cyberscan/api/queue";
import { getScanCost } from "@cyberscan/api/scan-cost";
import { assertPublicResolution, normalizeTarget, validateScope } from "@cyberscan/api/scope";
import { createProjectSchema, createScanSchema } from "@cyberscan/shared";
import { toNodeHandler, fromNodeHeaders } from "better-auth/node";
import type { NextApiRequest, NextApiResponse } from "next";

const PUBLIC_READ_ONLY_PATHS = new Set(["/health", "/docs", "/openapi.json"]);
const MAX_BODY_BYTES = 1024 * 1024;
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
  res.status(status).json({ error, message });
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

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const originalUrl = req.url ?? "/";
  const apiUrl = originalUrl.replace(/^\/api(?=\/|\?|$)/, "") || "/";
  const pathname = apiUrl.split("?", 1)[0];

  if (pathname === "/auth" || pathname.startsWith("/auth/")) {
    await getNodeAuthHandler()(req, res);
    return;
  }

  if (pathname === "/v1/projects") {
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
    if (!session) {
      sendError(res, 401, "UNAUTHORIZED", "Sign in to access your projects.");
      return;
    }

    if (req.method === "GET") {
      const projects = await prisma.project.findMany({
        where: { userId: session.user.id },
        select: { id: true, name: true, verifiedAt: true, scopes: true, createdAt: true },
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
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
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
    if (initialProject.verifiedAt) {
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
          where: { id: projectId, userId: session.user.id, verificationToken: null, verifiedAt: null },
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
    if (!project || project.verifiedAt || !project.verificationToken) {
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

  const verifyDomainMatch = pathname.match(/^\/v1\/projects\/([^/]+)\/verify-domain$/);
  if (verifyDomainMatch) {
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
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
    if (project.verifiedAt) {
      res.status(200).json({ verified: true, verifiedAt: project.verifiedAt.toISOString() });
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
          verificationToken: project.verificationToken,
        },
        data: { verifiedAt },
      });
      if (result.count > 0) {
        await transaction.auditLog.create({
          data: { userId: session.user.id, action: "project.domain_verified", targetId: projectId },
        });
      }
      return result.count;
    });
    if (updated === 0) {
      const currentProject = await prisma.project.findFirst({
        where: { id: projectId, userId: session.user.id },
        select: { verifiedAt: true },
      });
      if (!currentProject?.verifiedAt) {
        sendError(res, 409, "VERIFICATION_STATE_CHANGED", "Project scope changed during verification. Request a new DNS challenge.");
        return;
      }
      res.status(200).json({ verified: true, verifiedAt: currentProject.verifiedAt.toISOString() });
      return;
    }
    res.status(200).json({ verified: true, verifiedAt: verifiedAt.toISOString() });
    return;
  }

  const scopesMatch = pathname.match(/^\/v1\/projects\/([^/]+)\/scopes$/);
  if (scopesMatch) {
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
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

  if (pathname === "/v1/credits/balance") {
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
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

  if (pathname === "/v1/scans") {
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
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
    if (!hasSameOrigin(req)) {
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
    const scope = validateScope(target, project.scopes);
    if (!scope.allowed) {
      sendError(res, 403, "OUT_OF_SCOPE", scope.reason);
      return;
    }
    const priorHold = await prisma.creditLedger.findUnique({
      where: { idempotencyKey: holdIdempotencyKey },
    });
    if (priorHold) {
      const priorScan = priorHold.referenceId
        ? await prisma.scan.findFirst({
          where: { id: priorHold.referenceId, project: { userId: session.user.id } },
          select: { id: true, projectId: true, target: true, type: true, status: true, options: true },
        })
        : null;
      if (!priorScan || priorScan.projectId !== project.id || priorScan.target !== target || priorScan.type !== parsed.data.type
        || JSON.stringify(priorScan.options ?? {}) !== JSON.stringify(parsed.data.options ?? {})) {
        sendError(res, 409, "IDEMPOTENCY_KEY_REUSED", "This Idempotency-Key was already used for a different scan request.");
        return;
      }
      res.status(202).json({ jobId: priorScan.id, status: priorScan.status, creditsReserved: credits });
      return;
    }
    try {
      await assertPublicResolution(target);
    } catch (error) {
      sendError(res, 403, "TARGET_BLOCKED", error instanceof Error ? error.message : "Target did not pass public-address checks.");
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
        await transaction.$queryRaw<Array<{ locked: boolean }>>`
          SELECT pg_advisory_xact_lock(hashtext(${session.user.id})) IS NULL AS locked
        `;
        const existingHold = await transaction.creditLedger.findUnique({
          where: { idempotencyKey: holdIdempotencyKey },
        });
        if (existingHold) {
          if (existingHold.referenceId) {
            const existingScan = await transaction.scan.findFirst({
              where: { id: existingHold.referenceId, project: { userId: session.user.id } },
              select: { projectId: true, target: true, type: true, options: true },
            });
            if (existingScan?.projectId === project.id && existingScan.target === target && existingScan.type === parsed.data.type
              && JSON.stringify(existingScan.options ?? {}) === JSON.stringify(parsed.data.options ?? {})) {
              return { kind: "existing" as const, scanId: existingHold.referenceId };
            }
          }
          return { kind: "conflict" as const };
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
            authorizedAt: new Date(parsed.data.authorization.acceptedTermsAt),
            holdId: holdIdempotencyKey,
            ...(parsed.data.options ? { options: parsed.data.options } : {}),
            logs: {
              create: {
                level: "info",
                stage: "queued",
                message: "Authorized passive scan accepted; credits reserved",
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
      if (reservation.kind === "existing") {
        res.status(202).json({ jobId: reservation.scanId, status: "QUEUED", creditsReserved: credits });
        return;
      }
      const scanId = reservation.scanId;
      try {
        await getScanQueue().add("scan", { scanId }, {
          jobId: scanId,
          attempts: 3,
          backoff: { type: "exponential", delay: 2000 },
          removeOnComplete: true,
          removeOnFail: true,
        });
      } catch (error) {
        console.error(`Scan ${scanId} was persisted but could not be queued immediately`, error);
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
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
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
    const session = await getAuth().api.getSession({ headers: fromNodeHeaders(req.headers) });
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
