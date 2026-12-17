import { getAuth, prisma } from "@cyberscan/api/auth";
import { createProjectSchema } from "@cyberscan/shared";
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
        include: { scopes: true },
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
      res.status(201).json(project);
      return;
    }

    res.setHeader("Allow", "GET, POST");
    sendError(res, 405, "METHOD_NOT_ALLOWED", "Use GET or POST for this endpoint.");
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
    res.status(200).json(updatedProject);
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
