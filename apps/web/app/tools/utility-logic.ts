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

export type HeaderAssessment = {
  name: string;
  severity: "low" | "medium";
  status: "present" | "missing" | "review";
  detail: string;
  remediation: string;
};

export function analyzeSecurityHeaders(rawHeaders: string): {
  headers: Record<string, string[]>;
  assessments: HeaderAssessment[];
} {
  if (!rawHeaders.trim()) throw new Error("Paste an HTTP response header block to analyze.");
  const headers: Record<string, string[]> = {};
  for (const rawLine of rawHeaders.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || /^HTTP\/\d(?:\.\d)?\s+\d{3}\b/i.test(line)) continue;
    const separator = line.indexOf(":");
    if (separator <= 0) throw new Error(`Invalid header line: ${line.slice(0, 80)}`);
    const name = line.slice(0, separator).trim().toLowerCase();
    const value = line.slice(separator + 1).trim();
    if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(name)) throw new Error(`Invalid HTTP header name: ${name}`);
    (headers[name] ??= []).push(value);
  }
  if (Object.keys(headers).length === 0) throw new Error("No HTTP headers were found in the input.");

  const assessments: HeaderAssessment[] = [];
  const check = (name: string, value: string | undefined, remediation: string, acceptable = Boolean(value)) => {
    assessments.push({
      name,
      severity: acceptable ? "low" : "medium",
      status: value ? (acceptable ? "present" : "review") : "missing",
      detail: value ? (acceptable ? `Observed: ${value}` : `Review observed value: ${value}`) : "Header not observed.",
      remediation,
    });
  };
  check("Strict-Transport-Security", headers["strict-transport-security"]?.[0], "Serve the site over HTTPS and configure an appropriate HSTS max-age.");
  check("Content-Security-Policy", headers["content-security-policy"]?.[0], "Define a restrictive Content-Security-Policy and validate it in report-only mode first.");
  check("X-Content-Type-Options", headers["x-content-type-options"]?.[0], "Set X-Content-Type-Options: nosniff.", (headers["x-content-type-options"]?.[0] ?? "").toLowerCase() === "nosniff");
  const csp = headers["content-security-policy"]?.join("; ") ?? "";
  const frameDefense = headers["x-frame-options"]?.[0] || /(?:^|;)\s*frame-ancestors\b/i.test(csp);
  assessments.push({
    name: "Clickjacking protection",
    severity: frameDefense ? "low" : "medium",
    status: frameDefense ? "present" : "missing",
    detail: frameDefense ? "X-Frame-Options or CSP frame-ancestors observed." : "Neither X-Frame-Options nor CSP frame-ancestors was observed.",
    remediation: "Set X-Frame-Options or a Content-Security-Policy frame-ancestors directive.",
  });
  check("Referrer-Policy", headers["referrer-policy"]?.[0], "Choose a restrictive Referrer-Policy such as strict-origin-when-cross-origin.");
  check("Permissions-Policy", headers["permissions-policy"]?.[0], "Disable browser features that the site does not need.");
  for (const cookie of headers["set-cookie"] ?? []) {
    const name = cookie.split("=", 1)[0] || "Cookie";
    const flags = ["secure", "httponly", "samesite"].filter((flag) => new RegExp(`(?:^|;)\\s*${flag}(?:=|;|$)`, "i").test(cookie));
    const missing = ["Secure", "HttpOnly", "SameSite"].filter((flag) => !flags.includes(flag.toLowerCase()));
    assessments.push({
      name: `Set-Cookie: ${name}`,
      severity: missing.length === 0 ? "low" : "medium",
      status: missing.length === 0 ? "present" : "review",
      detail: missing.length === 0 ? "Secure, HttpOnly, and SameSite attributes observed." : `Review missing attributes: ${missing.join(", ")}.`,
      remediation: "Apply Secure, HttpOnly, and an appropriate SameSite attribute to session cookies.",
    });
  }
  return { headers, assessments };
}

export type PasswordEstimate = {
  score: 0 | 1 | 2 | 3 | 4;
  label: "Very weak" | "Weak" | "Fair" | "Strong" | "Very strong";
  feedback: string[];
};

export function estimatePasswordStrength(password: string): PasswordEstimate {
  if (!password) return { score: 0, label: "Very weak", feedback: ["Enter a password to see a local estimate."] };
  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (password.length >= 16) score += 1;
  const classes = [
    /[a-z]/.test(password),
    /[A-Z]/.test(password),
    /\d/.test(password),
    /[^a-zA-Z0-9]/.test(password),
  ].filter(Boolean).length;
  if (classes >= 2) score += 1;
  if (classes >= 3 && password.length >= 12) score += 1;
  if (/(.)\1{2,}/.test(password) || /^(?:password|qwerty|letmein|admin|welcome|123456)/i.test(password)) score = Math.min(score, 1);
  const cappedScore = Math.min(score, 4) as PasswordEstimate["score"];
  const labels: PasswordEstimate["label"][] = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
  const feedback: string[] = [];
  if (password.length < 16) feedback.push("Prefer a longer passphrase; aim for 16 or more characters.");
  if (classes < 3) feedback.push("Consider mixing words with numbers or symbols, without relying on predictable substitutions.");
  if (score <= 1) feedback.push("Avoid common words, repeated characters, and predictable sequences.");
  if (feedback.length === 0) feedback.push("This is a local heuristic only; use a unique password and a password manager.");
  return { score: cappedScore, label: labels[cappedScore], feedback };
}

export type UrlInspection = {
  protocol: string;
  hostname: string;
  port: string;
  pathname: string;
  query: Array<[string, string]>;
  hasCredentials: boolean;
  fragment: string;
  warnings: string[];
};

export function inspectUrl(input: string): UrlInspection {
  let parsed: URL;
  try {
    parsed = new URL(input.trim());
  } catch {
    throw new Error("Enter a complete absolute URL, including its scheme.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only HTTP and HTTPS URLs can be inspected.");
  }
  const warnings: string[] = [];
  if (parsed.protocol !== "https:") warnings.push("This URL uses HTTP and is not encrypted in transit.");
  if (parsed.username || parsed.password) warnings.push("The URL contains user information; avoid sharing credential-bearing URLs.");
  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") warnings.push("The URL uses a non-standard port.");
  if (parsed.hostname.startsWith("xn--") || parsed.hostname.split(".").some((part) => part.startsWith("xn--"))) {
    warnings.push("The hostname contains an internationalized (punycode) label; verify it carefully.");
  }
  return {
    protocol: parsed.protocol,
    hostname: parsed.hostname,
    port: parsed.port || (parsed.protocol === "https:" ? "443" : "80"),
    pathname: parsed.pathname,
    query: [...parsed.searchParams.entries()],
    hasCredentials: Boolean(parsed.username || parsed.password),
    fragment: parsed.hash,
    warnings,
  };
}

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
