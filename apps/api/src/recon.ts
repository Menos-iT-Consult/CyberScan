import { resolve } from "node:dns/promises";
import https from "node:https";
import { isIP } from "node:net";
import tls from "node:tls";
import { resolvePublicAddresses } from "./scope.js";

type RecordMap = Record<string, unknown>;

async function dnsRecord(host: string, type: "A" | "AAAA" | "MX" | "TXT" | "CNAME" | "NS"): Promise<unknown> {
  try {
    return await resolve(host, type);
  } catch {
    return [];
  }
}

async function certificate(host: string, address: string): Promise<RecordMap> {
  return new Promise((resolvePromise) => {
    const socket = tls.connect({
      host: address,
      port: 443,
      ...(isIP(host) === 0 ? { servername: host } : {}),
      rejectUnauthorized: false,
      timeout: 5000,
    }, () => {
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

async function headers(host: string, address: string, family: number): Promise<RecordMap> {
  return new Promise((resolvePromise, reject) => {
    const agent = new https.Agent({
      lookup: (_hostname, _options, callback) => callback(null, address, family),
    });
    const request = https.request({
      hostname: host,
      port: 443,
      method: "HEAD",
      agent,
      headers: { "User-Agent": "CyberScan/authorized-passive-recon" },
      timeout: 8000,
      ...(isIP(host) === 0 ? { servername: host } : {}),
    }, (response) => {
      const result = {
        status: response.statusCode ?? 0,
        headers: Object.fromEntries(
          Object.entries(response.headers)
            .filter((entry): entry is [string, string | string[]] => entry[1] !== undefined)
            .map(([name, value]) => [name, Array.isArray(value) ? value.join(", ") : value]),
        ),
      };
      response.resume();
      response.once("end", () => {
        agent.destroy();
        resolvePromise(result);
      });
    });
    request.once("timeout", () => request.destroy(new Error("HTTPS request timed out")));
    request.once("error", (error) => {
      agent.destroy();
      reject(error);
    });
    request.end();
  });
}

export async function runPassiveRecon(target: string, type: string): Promise<{ kind: string; payload: RecordMap }[]> {
  if (type !== "DNS" && type !== "TLS_HEADERS") {
    throw new Error("Only DNS and TLS_HEADERS passive scans are enabled.");
  }
  const addresses = await resolvePublicAddresses(target);
  const results: { kind: string; payload: RecordMap }[] = [];
  if (type === "DNS" || type === "TLS_HEADERS") {
    const dns: RecordMap = {};
    for (const recordType of ["A", "AAAA", "MX", "TXT", "CNAME", "NS"] as const) {
      dns[recordType] = await dnsRecord(target, recordType);
    }
    results.push({ kind: "DNS", payload: dns });
  }
  if (type === "TLS_HEADERS") {
    const address = addresses[0];
    if (!address) throw new Error("Target did not resolve to a public address.");
    results.push({ kind: "TLS", payload: await certificate(target, address.address) });
    try {
      const response = await headers(target, address.address, address.family);
      results.push({ kind: "HTTP_HEADERS", payload: response });
    } catch (error) {
      results.push({ kind: "HTTP_HEADERS", payload: { error: error instanceof Error ? error.message : "Request failed" } });
    }
  }
  return results;
}
