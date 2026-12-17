export type JwtDecoded = {
  header: unknown;
  payload: unknown;
};

function decodeBase64UrlSegment(segment: string): string {
  const base64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

export function decodeJwt(token: string): JwtDecoded {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    throw new Error("Enter a compact JWT with header, payload, and signature segments.");
  }

  try {
    return {
      header: JSON.parse(decodeBase64UrlSegment(parts[0])) as unknown,
      payload: JSON.parse(decodeBase64UrlSegment(parts[1])) as unknown,
    };
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Enter a compact JWT")) throw error;
    throw new Error("The JWT header or payload is not valid Base64URL-encoded JSON.");
  }
}

export function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function base64ToText(value: string): string {
  const binary = atob(value.replace(/\s+/g, ""));
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function encodeHex(value: string): string {
  return Array.from(new TextEncoder().encode(value), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function decodeHex(value: string): string {
  const hex = value.replace(/\s+/g, "");
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(hex)) {
    throw new Error("Hex input must contain complete byte pairs.");
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let offset = 0; offset < hex.length; offset += 2) {
    bytes[offset / 2] = Number.parseInt(hex.slice(offset, offset + 2), 16);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function encodeHtml(value: string): string {
  const entities: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "\"": "&quot;",
    "'": "&#39;",
  };
  return value.replace(/[&<>"']/g, (character) => entities[character]);
}

function decodeHtml(value: string): string {
  const textarea = document.createElement("textarea");
  textarea.innerHTML = value;
  return textarea.value;
}

export type ConversionMode = "base64" | "url" | "hex" | "html" | "sha256";

export async function convertText(
  value: string,
  mode: ConversionMode,
  action: "encode" | "decode",
): Promise<string> {
  if (mode === "sha256") {
    if (action === "decode") throw new Error("SHA-256 is one-way; choose Encode / Hash.");
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  }
  if (mode === "base64") {
    return action === "encode"
      ? bytesToBase64(new TextEncoder().encode(value))
      : base64ToText(value);
  }
  if (mode === "url") {
    return action === "encode" ? encodeURIComponent(value) : decodeURIComponent(value);
  }
  if (mode === "hex") {
    return action === "encode" ? encodeHex(value) : decodeHex(value);
  }
  return action === "encode" ? encodeHtml(value) : decodeHtml(value);
}

export function parseIPv4(value: string): number {
  const parts = value.trim().split(".");
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part))) {
    throw new Error("Enter a valid IPv4 address.");
  }
  const octets = parts.map(Number);
  if (octets.some((octet) => octet < 0 || octet > 255)) {
    throw new Error("IPv4 octets must be between 0 and 255.");
  }
  return octets.reduce((address, octet) => address * 256 + octet, 0);
}

export function formatIPv4(address: number): string {
  return [
    (address >>> 24) & 255,
    (address >>> 16) & 255,
    (address >>> 8) & 255,
    address & 255,
  ].join(".");
}

export type CidrCalculation = {
  includesAddress: boolean;
  network: string;
  broadcast: string;
  firstUsable: string;
  lastUsable: string;
  prefix: number;
  addressCount: number;
};

export function calculateIPv4Cidr(addressInput: string, cidrInput: string): CidrCalculation {
  const [networkInput, prefixInput, extra] = cidrInput.trim().split("/");
  if (!networkInput || prefixInput === undefined || extra !== undefined || !/^\d{1,2}$/.test(prefixInput)) {
    throw new Error("Enter a CIDR block in address/prefix form, such as 10.0.0.0/24.");
  }
  const prefix = Number(prefixInput);
  if (prefix < 0 || prefix > 32) throw new Error("IPv4 prefix length must be between 0 and 32.");

  const address = parseIPv4(addressInput);
  const networkAddress = parseIPv4(networkInput);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (networkAddress & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  const usableStart = prefix <= 30 ? network + 1 : network;
  const usableEnd = prefix <= 30 ? broadcast - 1 : broadcast;

  return {
    includesAddress: ((address & mask) >>> 0) === network,
    network: formatIPv4(network),
    broadcast: formatIPv4(broadcast),
    firstUsable: formatIPv4(usableStart),
    lastUsable: formatIPv4(usableEnd),
    prefix,
    addressCount: 2 ** (32 - prefix),
  };
}
