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

export type LocalCheck = {
  name: string;
  status: "good" | "review" | "risk" | "not-provided";
  detail: string;
  recommendation: string;
};

export function analyzeCspPolicy(input: string): { directives: Array<[string, string]>; checks: LocalCheck[] } {
  let policy = input.trim().replace(/^content-security-policy(?:-report-only)?\s*:/i, "").replace(/\r?\n/g, " ");
  if (!policy) throw new Error("Paste a Content-Security-Policy value to analyze.");

  const directives = new Map<string, string[]>();
  const checks: LocalCheck[] = [];
  for (const rawDirective of policy.split(";")) {
    const tokens = rawDirective.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (!/^[a-z][a-z0-9-]*$/.test(name)) throw new Error(`Invalid CSP directive: ${tokens[0]}`);
    if (directives.has(name)) {
      checks.push({
        name: `Duplicate ${name}`,
        status: "review",
        detail: "A directive appears more than once; browsers generally use the first occurrence.",
        recommendation: "Keep one intentional value for each directive.",
      });
      continue;
    }
    directives.set(name, tokens.slice(1));
  }
  if (directives.size === 0) throw new Error("No CSP directives were found.");

  const has = (name: string) => directives.has(name);
  const sourcesForScript = directives.get("script-src") ?? directives.get("default-src") ?? [];
  const scriptSources = sourcesForScript.map((source) => source.toLowerCase());
  const check = (name: string, status: LocalCheck["status"], detail: string, recommendation: string) => {
    checks.push({ name, status, detail, recommendation });
  };

  check(
    "default-src",
    has("default-src") ? "good" : "review",
    has("default-src") ? "A default fallback directive is present." : "No default-src fallback was supplied.",
    "Define a restrictive default-src and explicitly allow only required resources.",
  );
  check(
    "object-src",
    directives.get("object-src")?.includes("'none'") ? "good" : "review",
    directives.get("object-src")?.includes("'none'") ? "object-src blocks plugin content." : "object-src is not explicitly set to 'none'.",
    "Use object-src 'none' unless legacy plugin content is required.",
  );
  check(
    "base-uri",
    has("base-uri") ? "good" : "review",
    has("base-uri") ? "A base-uri restriction is present." : "No base-uri restriction was supplied.",
    "Set base-uri to 'self' or 'none' to reduce base-tag injection risk.",
  );
  check(
    "frame-ancestors",
    has("frame-ancestors") ? "good" : "review",
    has("frame-ancestors") ? "A framing policy is present." : "No frame-ancestors directive was supplied.",
    "Restrict framing with frame-ancestors; this directive cannot be delivered through a meta element.",
  );

  for (const [source, detail] of [
    ["'unsafe-inline'", "script execution allows unsafe-inline."],
    ["'unsafe-eval'", "script execution allows unsafe-eval."],
    ["*", "the effective script source list contains a wildcard."],
    ["data:", "the effective script source list allows data URLs."],
  ] as const) {
    if (scriptSources.includes(source)) {
      check(
        `script-src ${source}`,
        "risk",
        detail,
        "Prefer nonce- or hash-based script allow-lists and remove broad execution sources where possible.",
      );
    }
  }
  if (!checks.some((check) => check.name.startsWith("script-src "))) {
    check("script-src", "good", "No common broad script-source allowance was found in the supplied directives.", "Review the policy against the application's actual resource requirements.");
  }

  return {
    directives: [...directives].map(([name, values]) => [name, values.join(" ")]),
    checks,
  };
}

export function analyzeSecurityTxt(input: string, now = new Date()): {
  fields: Array<[string, string[]]>;
  checks: LocalCheck[];
} {
  if (!input.trim()) throw new Error("Paste a security.txt file to validate.");
  const fields = new Map<string, string[]>();
  for (const rawLine of input.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const separator = line.indexOf(":");
    if (separator <= 0) throw new Error(`Invalid security.txt field: ${line.slice(0, 80)}`);
    const name = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim();
    if (!/^[A-Za-z][A-Za-z0-9-]*$/.test(name) || !value) {
      throw new Error(`Invalid security.txt field: ${line.slice(0, 80)}`);
    }
    const key = name.toLowerCase();
    const values = fields.get(key) ?? [];
    values.push(value);
    fields.set(key, values);
  }
  if (fields.size === 0) throw new Error("No security.txt fields were found.");

  const checks: LocalCheck[] = [];
  const contacts = fields.get("contact") ?? [];
  if (contacts.length === 0) {
    checks.push({ name: "Contact", status: "risk", detail: "No Contact field was supplied.", recommendation: "Provide at least one reachable mailto: or HTTPS contact." });
  } else {
    const invalidContacts = contacts.filter((contact) => {
      if (/^mailto:/i.test(contact)) return !/^mailto:[^\s@]+@[^\s@]+\.[^\s@]+$/i.test(contact);
      try {
        const url = new URL(contact);
        return url.protocol !== "https:" || !url.hostname || Boolean(url.username || url.password);
      } catch {
        return true;
      }
    });
    checks.push({
      name: "Contact",
      status: invalidContacts.length ? "review" : "good",
      detail: invalidContacts.length ? `Review invalid or unsupported contact value(s): ${invalidContacts.join(", ")}.` : `${contacts.length} mailto: or HTTPS contact value(s) supplied.`,
      recommendation: "Keep each contact reachable and monitored by the security team.",
    });
  }

  const expires = fields.get("expires")?.[0];
  if (!expires) {
    checks.push({ name: "Expires", status: "risk", detail: "No Expires field was supplied.", recommendation: "Set an ISO 8601 expiration timestamp with a timezone and renew the file before it expires." });
  } else if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(expires) || !Number.isFinite(Date.parse(expires))) {
    checks.push({ name: "Expires", status: "risk", detail: "Expires is not a valid timezone-qualified ISO 8601 timestamp.", recommendation: "Use a value such as 2030-01-01T00:00:00Z and schedule renewal." });
  } else {
    const expired = Date.parse(expires) <= now.getTime();
    checks.push({
      name: "Expires",
      status: expired ? "risk" : "good",
      detail: expired ? "The supplied security.txt expiration time has passed." : "A future, timezone-qualified expiration time is supplied.",
      recommendation: "Keep Expires in the future and monitor it so the disclosure channel remains current.",
    });
  }

  return { fields: [...fields], checks };
}

export type DnsPostureInput = {
  spf: string;
  dmarc: string;
  caa: string;
  mtaSts: string;
  tlsRpt: string;
  dnssec: "unknown" | "enabled" | "disabled";
};

export function analyzeDnsPosture(input: DnsPostureInput): LocalCheck[] {
  const checks: LocalCheck[] = [];
  const add = (name: string, status: LocalCheck["status"], detail: string, recommendation: string) => {
    checks.push({ name, status, detail, recommendation });
  };
  const spf = input.spf.trim();
  if (!spf) {
    add("SPF", "not-provided", "No SPF value was entered; this tool does not query DNS.", "Paste the observed TXT value for the domain's SPF record.");
  } else if (!/^v=spf1(?:\s|$)/i.test(spf)) {
    add("SPF", "risk", "The value does not begin with v=spf1.", "Confirm that you pasted the complete SPF TXT record.");
  } else {
    const all = spf.match(/(?:^|\s)([~?+-]?all)(?:\s|$)/i)?.[1]?.toLowerCase();
    const directLookups = spf.split(/\s+/).slice(1).filter((term) => /^(?:include:|exists:|redirect=|a(?::|\/|$)|mx(?::|\/|$))/i.test(term)).length;
    add(
      "SPF",
      all === "-all" ? "good" : all === "~all" ? "review" : "risk",
      `${all ? `Terminal mechanism: ${all}.` : "No terminal all mechanism was found."} ${directLookups} direct DNS-lookup term(s) found; nested includes are not resolved.`,
      "Review all authorized senders, keep the full DNS lookup chain within SPF limits, and choose a deliberate terminal mechanism.",
    );
  }

  const dmarc = input.dmarc.trim();
  if (!dmarc) {
    add("DMARC", "not-provided", "No DMARC value was entered; this tool does not query DNS.", "Paste the observed _dmarc TXT record value.");
  } else if (!/^v=DMARC1(?:\s*;|$)/i.test(dmarc)) {
    add("DMARC", "risk", "The value does not begin with v=DMARC1.", "Confirm that you pasted a valid DMARC TXT record.");
  } else {
    const policy = dmarc.match(/(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b/i)?.[1]?.toLowerCase();
    add(
      "DMARC",
      policy === "quarantine" || policy === "reject" ? "good" : policy === "none" ? "review" : "risk",
      policy ? `Published policy value: p=${policy}.` : "No valid p= policy tag was found.",
      "Start with monitoring if needed, review aggregate reports, then enforce quarantine or reject when legitimate sending sources are aligned.",
    );
  }

  const caa = input.caa.trim();
  if (!caa) {
    add("CAA", "not-provided", "No CAA values were entered; this tool does not query DNS.", "Paste observed CAA records to review which certificate authorities may issue certificates.");
  } else {
    const records = caa.split(/\r?\n/).map((line) => line.trim().replace(/^CAA\s+/i, "")).filter(Boolean);
    const invalid = records.filter((record) => !/^\d+\s+(?:issue|issuewild|iodef)\s+.+$/i.test(record));
    add(
      "CAA",
      invalid.length ? "review" : "good",
      invalid.length ? `Could not parse ${invalid.length} supplied CAA record(s).` : `${records.length} record(s) use a recognized CAA tag and format.`,
      "Confirm CAA authorizations match your certificate providers and include required subdomain or incident-reporting policies.",
    );
  }

  const mtaSts = input.mtaSts.trim();
  if (!mtaSts) {
    add("MTA-STS", "not-provided", "No MTA-STS TXT value was entered; this tool does not query DNS or fetch the policy file.", "If using MTA-STS, paste the observed _mta-sts TXT record and separately verify the HTTPS policy file.");
  } else {
    const valid = /^v=STSv1(?:\s*;|$)/i.test(mtaSts) && /(?:^|;)\s*id\s*=\s*[^;\s]+/i.test(mtaSts);
    add("MTA-STS", valid ? "good" : "review", valid ? "Version and id tags are present." : "Expected v=STSv1 and an id tag in the supplied record.", "Ensure the referenced HTTPS policy is available and matches the advertised mode and MX hosts.");
  }

  const tlsRpt = input.tlsRpt.trim();
  if (!tlsRpt) {
    add("TLS-RPT", "not-provided", "No TLS-RPT TXT value was entered; this tool does not query DNS.", "If using TLS-RPT, paste the observed _smtp._tls TXT record.");
  } else {
    const valid = /^v=TLSRPTv1(?:\s*;|$)/i.test(tlsRpt) && /(?:^|;)\s*rua\s*=\s*(?:mailto:|https:\/\/)[^;\s]+/i.test(tlsRpt);
    add("TLS-RPT", valid ? "good" : "review", valid ? "Version and reporting destination are present." : "Expected v=TLSRPTv1 and a mailto: or HTTPS rua destination.", "Use a monitored reporting destination and review incoming TLS reports.");
  }

  add(
    "DNSSEC",
    input.dnssec === "enabled" ? "good" : input.dnssec === "disabled" ? "review" : "not-provided",
    input.dnssec === "enabled" ? "Marked enabled by the user; no DNS validation was performed." : input.dnssec === "disabled" ? "Marked disabled by the user." : "Status is unknown; no DNS validation was performed.",
    "Verify DNSSEC status with your DNS provider or a trusted validating resolver.",
  );
  return checks;
}
