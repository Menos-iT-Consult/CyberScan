import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

export type ScopeRule = { type: string; value: string; enabled?: boolean };

export function normalizeTarget(value: string): string | null {
  let target = value.trim().toLowerCase();
  if (target.includes("://")) {
    try {
      target = new URL(target).hostname;
    } catch {
      return null;
    }
  }
  target = target.replace(/^\*\./, "").replace(/\.$/, "");
  if (target.length > 253 || target.includes("/") || /\s/.test(target)) return null;
  return target;
}

export function ipv4Blocked(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b] = parts;
  return (
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 0) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

export function ipv6Blocked(ip: string): boolean {
  const normalized = ip.toLowerCase().split("%")[0];
  return (
    normalized === "::1" ||
    normalized === "::" ||
    normalized.startsWith("fc") ||
    normalized.startsWith("fd") ||
    normalized.startsWith("fe8") ||
    normalized.startsWith("fe9") ||
    normalized.startsWith("fea") ||
    normalized.startsWith("feb") ||
    normalized.startsWith("::ffff:127.") ||
    normalized.startsWith("::ffff:10.") ||
    normalized.startsWith("::ffff:169.254.")
  );
}

export function cidrContains(cidr: string, ip: string): boolean {
  if (!cidr.includes("/")) return cidr === ip;
  if (isIP(ip) !== 4 || isIP(cidr.split("/")[0]) !== 4) return false;
  const [rawBase, rawPrefix] = cidr.split("/");
  const prefix = Number(rawPrefix);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const toInt = (value: string) => value.split(".").reduce((acc, octet) => (acc * 256) + Number(octet), 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((toInt(rawBase) >>> 0) & mask) === ((toInt(ip) >>> 0) & mask);
}

export function targetMatchesRule(target: string, rule: ScopeRule): boolean {
  if (rule.enabled === false) return false;
  const value = normalizeTarget(rule.value) ?? rule.value.toLowerCase();
  if (rule.type === "ALLOW_DOMAIN" || rule.type === "DENY_DOMAIN") {
    if (value.startsWith("*.")) return target === value.slice(2) || target.endsWith("." + value.slice(2));
    return target === value || target.endsWith("." + value);
  }
  if (rule.type === "ALLOW_CIDR" || rule.type === "DENY_CIDR") return cidrContains(value, target);
  return false;
}

export function validateScope(target: string, rules: ScopeRule[]): { allowed: boolean; reason: string } {
  const normalized = normalizeTarget(target);
  if (!normalized) return { allowed: false, reason: "Invalid target" };
  if (isIP(normalized)) {
    if (ipv4Blocked(normalized) || ipv6Blocked(normalized)) {
      return { allowed: false, reason: "Private, loopback, or link-local addresses are prohibited" };
    }
  }
  const denies = rules.filter((rule) => rule.enabled !== false && rule.type.startsWith("DENY"));
  if (denies.some((rule) => targetMatchesRule(normalized, rule))) {
    return { allowed: false, reason: "Target matched an explicit deny rule" };
  }
  const allows = rules.filter((rule) => rule.enabled !== false && rule.type.startsWith("ALLOW"));
  if (!allows.some((rule) => targetMatchesRule(normalized, rule))) {
    return { allowed: false, reason: "Target is outside the project's authorized scope" };
  }
  return { allowed: true, reason: "Target is in scope" };
}

export async function assertPublicResolution(target: string): Promise<void> {
  if (isIP(target)) {
    if (ipv4Blocked(target) || ipv6Blocked(target)) throw new Error("Blocked private or loopback target");
    return;
  }
  const addresses = await lookup(target, { all: true });
  if (addresses.length === 0) throw new Error("Target did not resolve");
  for (const address of addresses) {
    if (ipv4Blocked(address.address) || ipv6Blocked(address.address)) {
      throw new Error("Target resolves to a prohibited private or link-local address");
    }
  }
}
