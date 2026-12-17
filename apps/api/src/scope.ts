import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";

export type ScopeRule = { type: string; value: string; enabled?: boolean };
type ResolvedAddress = { address: string; family: number };

export function normalizeTarget(value: string): string | null {
  let target = value.trim().toLowerCase();
  if (target.includes("://")) {
    try {
      target = new URL(target).hostname.replace(/^\[|\]$/g, "");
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
    (a === 192 && b === 0 && parts[2] === 0) ||
    (a === 192 && b === 0 && parts[2] === 2) ||
    (a === 192 && b === 88 && parts[2] === 99) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && parts[2] === 100) ||
    (a === 203 && b === 0 && parts[2] === 113) ||
    a >= 224 ||
    (a === 0) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

export function ipv6Blocked(ip: string): boolean {
  const normalized = ip.toLowerCase().split("%")[0];
  const mappedDotted = normalized.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mappedDotted) return ipv4Blocked(mappedDotted[1]);
  const mappedHex = normalized.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (mappedHex) {
    const high = Number.parseInt(mappedHex[1], 16);
    const low = Number.parseInt(mappedHex[2], 16);
    return ipv4Blocked(`${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`);
  }
  return (
    normalized === "::1" ||
    normalized === "::" ||
    /^f[cd]/.test(normalized) ||
    /^fe[89ab]/.test(normalized) ||
    normalized.startsWith("2001:db8:") ||
    normalized.startsWith("2001:10:")
  );
}

export function cidrContains(cidr: string, ip: string): boolean {
  const parts = cidr.split("/");
  if (parts.length > 2) return false;
  const [rawBase, rawPrefix] = parts;
  const family = isIP(ip);
  if (!family || isIP(rawBase) !== family) return false;
  if (rawPrefix === undefined) return family === 4 ? rawBase === ip : ipv6ToBigInt(rawBase) === ipv6ToBigInt(ip);
  if (!/^\d+$/.test(rawPrefix)) return false;
  const prefix = Number(rawPrefix);
  const maxPrefix = family === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) return false;
  if (family === 6) {
    const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
    return (ipv6ToBigInt(rawBase) & mask) === (ipv6ToBigInt(ip) & mask);
  }
  const toInt = (value: string) => value.split(".").reduce((acc, octet) => (acc * 256) + Number(octet), 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((toInt(rawBase) >>> 0) & mask) === ((toInt(ip) >>> 0) & mask);
}

function ipv6ToBigInt(address: string): bigint {
  let normalized = address.toLowerCase().split("%")[0];
  if (normalized.includes(".")) {
    const lastColon = normalized.lastIndexOf(":");
    const octets = normalized.slice(lastColon + 1).split(".").map(Number);
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${high}:${low}`;
  }
  const [leftPart, rightPart = ""] = normalized.split("::");
  const left = leftPart ? leftPart.split(":") : [];
  const right = rightPart ? rightPart.split(":") : [];
  const groups = normalized.includes("::")
    ? [...left, ...Array(8 - left.length - right.length).fill("0"), ...right]
    : left;
  return groups.reduce((value, group) => (value << 16n) | BigInt(`0x${group || "0"}`), 0n);
}

export function targetMatchesRule(target: string, rule: ScopeRule): boolean {
  if (rule.enabled === false) return false;
  const wildcard = rule.value.trim().toLowerCase().startsWith("*.");
  const value = normalizeTarget(rule.value) ?? rule.value.toLowerCase();
  if (rule.type === "ALLOW_DOMAIN" || rule.type === "DENY_DOMAIN") {
    if (wildcard) return target === value || target.endsWith("." + value);
    return target === value;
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

export async function resolvePublicAddresses(target: string): Promise<ResolvedAddress[]> {
  if (isIP(target)) {
    if (ipv4Blocked(target) || ipv6Blocked(target)) throw new Error("Blocked private or loopback target");
    return [{ address: target, family: isIP(target) }];
  }
  const resolver = new Resolver();
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const noRecords = (error: NodeJS.ErrnoException) => error.code === "ENODATA" || error.code === "ENOTFOUND";
  const query = Promise.all([
    resolver.resolve4(target).then((values) => values.map((address) => ({ address, family: 4 }))).catch((error: NodeJS.ErrnoException) => {
      if (noRecords(error)) return [];
      throw error;
    }),
    resolver.resolve6(target).then((values) => values.map((address) => ({ address, family: 6 }))).catch((error: NodeJS.ErrnoException) => {
      if (noRecords(error)) return [];
      throw error;
    }),
  ]).then((addresses) => addresses.flat());
  const addresses = await Promise.race([
    query,
    new Promise<never>((_resolve, reject) => {
      timeout = setTimeout(() => {
        resolver.cancel();
        reject(new Error("Target DNS resolution timed out."));
      }, 5000);
    }),
  ]).finally(() => {
    if (timeout) clearTimeout(timeout);
  });
  resolver.cancel();
  if (addresses.length === 0) throw new Error("Target did not resolve");
  for (const address of addresses) {
    if (ipv4Blocked(address.address) || ipv6Blocked(address.address)) {
      throw new Error("Target resolves to a prohibited private or link-local address");
    }
  }
  return addresses;
}

export async function assertPublicResolution(target: string): Promise<void> {
  await resolvePublicAddresses(target);
}
