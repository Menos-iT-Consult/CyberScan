import { fastify } from "@cyberscan/api";
import type { NextApiRequest, NextApiResponse } from "next";

const PUBLIC_READ_ONLY_PATHS = new Set(["/health", "/docs", "/openapi.json"]);

export const config = {
  api: {
    bodyParser: false,
  },
};

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const originalUrl = req.url ?? "/";
  const apiUrl = originalUrl.replace(/^\/api(?=\/|\?|$)/, "") || "/";
  const pathname = apiUrl.split("?", 1)[0];

  if ((req.method !== "GET" && req.method !== "HEAD") || !PUBLIC_READ_ONLY_PATHS.has(pathname)) {
    res.status(503).json({
      error: "API_UNAVAILABLE",
      message: "API operations remain disabled until authentication and durable storage are implemented.",
    });
    return;
  }

  req.url = apiUrl;
  await fastify.ready();
  fastify.routing(req, res);
}
