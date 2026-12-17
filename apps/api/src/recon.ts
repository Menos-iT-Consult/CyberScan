import { resolve } from "node:dns/promises";
import tls from "node:tls";
import { assertPublicResolution } from "./scope.js";

type RecordMap = Record<string, unknown>;

async function dnsRecord(host: string, type: "A" | "AAAA" | "MX" | "TXT" | "CNAME" | "NS"): Promise<unknown> {
  try {
    return await resolve(host, type);
  } catch {
    return [];
  }
}

async function certificate(host: string): Promise<RecordMap> {
  return new Promise((resolvePromise) => {
    const socket = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: 5000 }, () => {
      const cert = socket.getPeerCertificate();
      resolvePromise({
        subject: cert.subject,
        issuer: cert.issuer,
        validFrom: cert.valid_from,
        validTo: cert.valid_to,
        protocol: socket.getProtocol(),
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ?? null,
      });
      socket.end();
    });
    socket.on("timeout", () => { socket.destroy(); resolvePromise({ error: "TLS timeout" }); });
    socket.on("error", (error) => resolvePromise({ error: error.message }));
  });
}

export async function runPassiveRecon(target: string, type: string): Promise<{ kind: string; payload: RecordMap }[]> {
  await assertPublicResolution(target);
  const results: { kind: string; payload: RecordMap }[] = [];
  if (type === "DNS" || type === "TLS_HEADERS" || type === "SUBDOMAIN_FINGERPRINT" || type === "DEEP") {
    const dns: RecordMap = {};
    for (const recordType of ["A", "AAAA", "MX", "TXT", "CNAME", "NS"] as const) {
      dns[recordType] = await dnsRecord(target, recordType);
    }
    results.push({ kind: "DNS", payload: dns });
  }
  if (type === "TLS_HEADERS" || type === "SUBDOMAIN_FINGERPRINT" || type === "DEEP") {
    results.push({ kind: "TLS", payload: await certificate(target) });
    try {
      const response = await fetch(`https://${target}`, { redirect: "manual", signal: AbortSignal.timeout(8000) });
      const headers: RecordMap = Object.fromEntries(response.headers.entries());
      results.push({ kind: "HTTP_HEADERS", payload: { status: response.status, headers } });
      const location = response.headers.get("location");
      if (location) results.push({ kind: "REDIRECT", payload: { location } });
    } catch (error) {
      results.push({ kind: "HTTP_HEADERS", payload: { error: error instanceof Error ? error.message : "Request failed" } });
    }
  }
  if (type === "SUBDOMAIN_FINGERPRINT" || type === "DEEP") {
    try {
      const response = await fetch(`https://crt.sh/?q=${encodeURIComponent("%." + target)}&output=json`, {
        headers: { "User-Agent": "CyberScan/authorized-reconnaissance" },
        signal: AbortSignal.timeout(10000),
      });
      const entries = await response.json() as Array<{ name_value?: string; issuer_name?: string }>;
      const names = [...new Set(entries.flatMap((entry) => (entry.name_value ?? "").split("\n")).filter((name) => name.endsWith("." + target) || name === target))];
      results.push({ kind: "SUBDOMAINS", payload: { source: "crt.sh", names, count: names.length } });
    } catch (error) {
      results.push({ kind: "SUBDOMAINS", payload: { source: "crt.sh", error: error instanceof Error ? error.message : "Lookup failed" } });
    }
  }
  return results;
}
