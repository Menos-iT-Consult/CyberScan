import { createHash, randomBytes } from "node:crypto";
import type { ApiKeyScope } from "@cyberscan/shared";

export const API_KEY_PREFIX = "cyb_live_";

export function createApiKeyCredentials() {
  const secret = `${API_KEY_PREFIX}${randomBytes(32).toString("base64url")}`;
  return {
    secret,
    keyPrefix: secret.slice(0, 17),
    keyHash: hashApiKey(secret),
  };
}

export function hashApiKey(secret: string): string {
  return createHash("sha256").update(secret).digest("hex");
}

export function parseBearerApiKey(header: string | string[] | undefined):
  | { kind: "missing" }
  | { kind: "invalid" }
  | { kind: "key"; secret: string } {
  if (header === undefined) return { kind: "missing" };
  if (Array.isArray(header)) return { kind: "invalid" };
  const match = /^Bearer (cyb_live_[A-Za-z0-9_-]+)$/.exec(header);
  return match ? { kind: "key", secret: match[1] } : { kind: "invalid" };
}

export function getRequiredApiKeyScope(pathname: string, method: string): ApiKeyScope | null {
  if (method === "GET" && (
    pathname === "/v1/projects"
    || /^\/v1\/projects\/[^/]+\/active-scan$/.test(pathname)
  )) {
    return "scope:read";
  }
  if (method === "POST" && (pathname === "/v1/scans" || pathname === "/v1/scans/upload")) {
    return "scans:write";
  }
  if (method === "GET" && (
    pathname === "/v1/scans"
    || /^\/v1\/scans\/[0-9a-f-]+(?:\/(?:report|logs|stream))?$/i.test(pathname)
    || pathname === "/v1/findings"
    || pathname === "/v1/credits/balance"
  )) {
    return "reports:read";
  }
  return null;
}
