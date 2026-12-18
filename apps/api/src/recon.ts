import { Resolver } from "node:dns/promises";
import https from "node:https";
import { isIP } from "node:net";
import tls from "node:tls";
import { cidrContains, resolvePublicAddresses } from "./scope.js";

type RecordMap = Record<string, unknown>;
type LookupAddress = { address: string; family: number };
type ScanOptions = { dkimSelector?: string };
type JsonResponse = { status: number; body: unknown };
type BootstrapService = [string[], string[]];
type BootstrapResponse = { services?: BootstrapService[] };

const ARCHIVE_HOST = "web.archive.org";
const IANA_HOST = "data.iana.org";
const MAX_REMOTE_BYTES = 1_000_000;
let domainBootstrap: Promise<BootstrapService[]> | undefined;
let ipv4Bootstrap: Promise<BootstrapService[]> | undefined;
let ipv6Bootstrap: Promise<BootstrapService[]> | undefined;

async function dnsRecord(host: string, type: "A" | "AAAA" | "MX" | "TXT" | "CNAME" | "NS"): Promise<unknown> {
  const resolver = new Resolver();
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      resolver.resolve(host, type),
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(() => {
          resolver.cancel();
          reject(new Error(`DNS ${type} lookup timed out.`));
        }, 5000);
      }),
    ]);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENODATA" || code === "ENOTFOUND") return [];
    throw error;
  } finally {
    if (timeout) clearTimeout(timeout);
    resolver.cancel();
  }
}

async function textRecords(host: string): Promise<string[]> {
  const resolver = new Resolver();
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const query = resolver.resolveTxt(host).then((records) => records.map((record) => record.join("")));
  try {
    return await Promise.race([
      query,
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(() => {
          resolver.cancel();
          reject(new Error("DNS TXT lookup timed out."));
        }, 5000);
      }),
    ]);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENODATA" || code === "ENOTFOUND") return [];
    throw error;
  } finally {
    if (timeout) clearTimeout(timeout);
    resolver.cancel();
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

async function requestJson(host: string, path: string, maxBytes = MAX_REMOTE_BYTES): Promise<JsonResponse> {
  const addresses = await resolvePublicAddresses(host);
  const address = addresses[0];
  if (!address) throw new Error("Remote service did not resolve to a public address.");
  return new Promise((resolvePromise, reject) => {
    const agent = new https.Agent({
      lookup: (_hostname, _options, callback) => callback(null, address.address, address.family),
    });
    const request = https.request({
      hostname: host,
      port: 443,
      path,
      method: "GET",
      agent,
      headers: { Accept: "application/json", "User-Agent": "CyberScan/authorized-passive-recon" },
      timeout: 8000,
      servername: host,
    }, (response) => {
      const status = response.statusCode ?? 0;
      if (status >= 300 && status < 400) {
        response.resume();
        agent.destroy();
        reject(new Error("Remote service returned a redirect; redirects are not followed."));
        return;
      }
      const contentLength = Number(response.headers["content-length"] ?? 0);
      if (contentLength > maxBytes) {
        response.destroy();
        agent.destroy();
        reject(new Error("Remote service response exceeded the size limit."));
        return;
      }
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      response.on("data", (chunk: Buffer | string) => {
        const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buffer.length;
        if (totalBytes > maxBytes) {
          response.destroy(new Error("Remote service response exceeded the size limit."));
          return;
        }
        chunks.push(buffer);
      });
      response.once("error", (error) => {
        agent.destroy();
        reject(error);
      });
      response.once("end", () => {
        agent.destroy();
        if (status < 200 || status >= 300) {
          reject(new Error(`Remote service returned HTTP ${status}.`));
          return;
        }
        try {
          resolvePromise({ status, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown });
        } catch {
          reject(new Error("Remote service returned invalid JSON."));
        }
      });
    });
    request.once("timeout", () => request.destroy(new Error("Remote service request timed out.")));
    request.once("error", (error) => {
      agent.destroy();
      reject(error);
    });
    request.end();
  });
}

async function getBootstrap(path: string): Promise<BootstrapService[]> {
  const response = await requestJson(IANA_HOST, path, MAX_REMOTE_BYTES);
  const body = response.body as BootstrapResponse;
  if (!Array.isArray(body.services)) throw new Error("IANA RDAP bootstrap response is invalid.");
  return body.services.filter((service): service is BootstrapService =>
    Array.isArray(service) && Array.isArray(service[0]) && Array.isArray(service[1]),
  );
}

async function findRdapBase(target: string): Promise<string> {
  const family = isIP(target);
  if (family === 4) {
    ipv4Bootstrap ??= getBootstrap("/rdap/ipv4.json").catch((error) => { ipv4Bootstrap = undefined; throw error; });
    const services = await ipv4Bootstrap;
    const match = services.find(([prefixes]) => prefixes.some((prefix) => cidrContains(prefix, target)));
    const base = match?.[1].find((url) => url.startsWith("https://"));
    if (!base) throw new Error("No HTTPS RDAP service is listed for this IP address.");
    return base;
  }
  if (family === 6) {
    ipv6Bootstrap ??= getBootstrap("/rdap/ipv6.json").catch((error) => { ipv6Bootstrap = undefined; throw error; });
    const services = await ipv6Bootstrap;
    const match = services.find(([prefixes]) => prefixes.some((prefix) => cidrContains(prefix, target)));
    const base = match?.[1].find((url) => url.startsWith("https://"));
    if (!base) throw new Error("No HTTPS RDAP service is listed for this IP address.");
    return base;
  }
  domainBootstrap ??= getBootstrap("/rdap/dns.json").catch((error) => { domainBootstrap = undefined; throw error; });
  const services = await domainBootstrap;
  const match = services
    .filter(([suffixes]) => suffixes.some((suffix) => target === suffix || target.endsWith(`.${suffix}`)))
    .sort((left, right) => Math.max(...right[0].map((suffix) => suffix.length)) - Math.max(...left[0].map((suffix) => suffix.length)))[0];
  const base = match?.[1].find((url) => url.startsWith("https://"));
  if (!base) throw new Error("No HTTPS RDAP service is listed for this domain suffix.");
  return base;
}

async function lookupRdap(base: string, resource: "domain" | "ip", target: string): Promise<RecordMap> {
  const endpoint = new URL(`${resource}/${encodeURIComponent(target)}`, base.endsWith("/") ? base : `${base}/`);
  if (endpoint.protocol !== "https:") throw new Error("RDAP registry must use HTTPS.");
  const response = await requestJson(endpoint.hostname, `${endpoint.pathname}${endpoint.search}`);
  const body = response.body as RecordMap;
  const nameservers = Array.isArray(body.nameservers)
    ? body.nameservers.slice(0, 100).map((entry) => (entry as RecordMap).ldhName ?? (entry as RecordMap).unicodeName).filter(Boolean)
    : [];
  const events = Array.isArray(body.events)
    ? body.events.slice(0, 50).map((entry) => ({ action: (entry as RecordMap).eventAction, date: (entry as RecordMap).eventDate }))
    : [];
  const entities = Array.isArray(body.entities)
    ? body.entities.slice(0, 50).map((entry) => (entry as RecordMap).handle).filter(Boolean)
    : [];
  return {
    type: resource,
    target,
    name: body.ldhName ?? body.name ?? null,
    handle: body.handle ?? null,
    startAddress: body.startAddress ?? null,
    endAddress: body.endAddress ?? null,
    nameservers,
    events,
    entities,
    status: Array.isArray(body.status) ? body.status.slice(0, 20) : [],
  };
}

async function runRdap(target: string, addresses: LookupAddress[]): Promise<RecordMap> {
  const base = await findRdapBase(target);
  const isAddress = isIP(target) !== 0;
  const records = [await lookupRdap(base, isAddress ? "ip" : "domain", target)];
  if (!isAddress) {
    const uniqueAddresses = [...new Set(addresses.map((item) => item.address))].slice(0, 5);
    for (const address of uniqueAddresses) {
      try {
        const addressBase = await findRdapBase(address);
        const [rdapRecord, asnLookup]: [RecordMap, RecordMap] = await Promise.all([
          lookupRdap(addressBase, "ip", address),
          requestJson("stat.ripe.net", `/data/network-info/data.json?resource=${encodeURIComponent(address)}`)
            .then((response): RecordMap => response.body as RecordMap)
            .catch((error): RecordMap => ({ error: error instanceof Error ? error.message : "ASN lookup failed." })),
        ]);
        records.push({ ...rdapRecord, asn: (asnLookup.data as RecordMap | undefined)?.asns ?? [], asnLookup });
      } catch (error) {
        records.push({ type: "ip", target: address, error: error instanceof Error ? error.message : "IP RDAP lookup failed." });
      }
    }
  } else {
    try {
      const response = await requestJson("stat.ripe.net", `/data/network-info/data.json?resource=${encodeURIComponent(target)}`);
      records.push({ type: "asn", target, ...(response.body as RecordMap) });
    } catch (error) {
      records.push({ type: "asn", target, error: error instanceof Error ? error.message : "ASN lookup failed." });
    }
  }
  return { source: "IANA RDAP bootstrap", records };
}

async function runEmailSecurity(target: string, selector?: string): Promise<RecordMap> {
  if (isIP(target) !== 0) throw new Error("Email security checks require a domain name.");
  const [rootTxt, dmarcTxt, dkimTxt] = await Promise.all([
    textRecords(target),
    textRecords(`_dmarc.${target}`),
    selector ? textRecords(`${selector}._domainkey.${target}`) : Promise.resolve([]),
  ]);
  const spfRecords = rootTxt.filter((record) => /^v=spf1(?:\s|$)/i.test(record));
  const dmarcRecords = dmarcTxt.filter((record) => /^v=dmarc1(?:\s|$)/i.test(record));
  const dkimRecords = dkimTxt.filter((record) => /^v=dkim1(?:\s|$)/i.test(record) || /(?:^|;)\s*p=/i.test(record));
  const spfPermissive = spfRecords.some((record) => /(?:^|\s)\+?all(?:\s|$)/i.test(record));
  const dmarcPolicies = dmarcRecords.map((record) => record.match(/(?:^|;)\s*p=([^;\s]+)/i)?.[1]?.toLowerCase()).filter(Boolean);
  return {
    domain: target,
    spf: {
      records: spfRecords,
      risk: spfPermissive ? "permissive" : spfRecords.length ? "review" : "missing",
      suggestions: spfRecords.length ? [] : [`${target} TXT "v=spf1 include:<your-mail-provider> -all"`],
    },
    dmarc: {
      records: dmarcRecords,
      policy: dmarcPolicies[0] ?? null,
      risk: !dmarcRecords.length ? "missing" : dmarcPolicies.includes("none") ? "monitoring_only" : "review",
      suggestions: dmarcRecords.length ? [] : [`_dmarc.${target} TXT "v=DMARC1; p=none; rua=mailto:dmarc@${target}"`],
    },
    dkim: {
      checked: Boolean(selector),
      selector: selector ?? null,
      records: dkimRecords,
      note: selector ? "Only the supplied selector was checked." : "Provide a known selector to check its DNS record; selectors are not guessed.",
    },
  };
}

async function runArchiveLookup(target: string): Promise<RecordMap> {
  if (isIP(target) !== 0) throw new Error("Archive URL collection requires a domain name.");
  const params = new URLSearchParams({
    url: target,
    matchType: "domain",
    output: "json",
    filter: "statuscode:200",
    fl: "original,timestamp",
    collapse: "urlkey",
    limit: "200",
  });
  const response = await requestJson(ARCHIVE_HOST, `/cdx/search/cdx?${params.toString()}`);
  const { urls, truncated } = parseArchiveRows(response.body, target);
  return { source: "Internet Archive CDX", target, count: urls.length, truncated, urls };
}

export function parseArchiveRows(body: unknown, target: string): { urls: { url: string; timestamp: string | null }[]; truncated: boolean } {
  if (!Array.isArray(body)) throw new Error("Archive service returned an unexpected response.");
  const [header, ...rows] = body as unknown[][];
  const columns = Array.isArray(header) ? header.map(String) : [];
  const urlIndex = columns.indexOf("original");
  const timestampIndex = columns.indexOf("timestamp");
  const urls = rows.slice(0, 200).flatMap((row) => {
    if (!Array.isArray(row) || typeof row[urlIndex] !== "string") return [];
    try {
      const parsed = new URL(row[urlIndex] as string);
      if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !(parsed.hostname === target || parsed.hostname.endsWith(`.${target}`))) return [];
      return [{ url: parsed.toString(), timestamp: typeof row[timestampIndex] === "string" ? row[timestampIndex] : null }];
    } catch {
      return [];
    }
  });
  return { urls, truncated: rows.length >= 200 };
}

export async function runPassiveRecon(target: string, type: string, options: ScanOptions = {}): Promise<{ kind: string; payload: RecordMap }[]> {
  if (!["DNS", "TLS_HEADERS", "WEB_SECURITY", "EMAIL_SECURITY", "RDAP_ASN", "ARCHIVE_URLS"].includes(type)) {
    throw new Error("This passive tool is not enabled.");
  }
  const addresses = await resolvePublicAddresses(target);
  if (type === "EMAIL_SECURITY") return [{ kind: "EMAIL_SECURITY", payload: await runEmailSecurity(target, options.dkimSelector) }];
  if (type === "RDAP_ASN") return [{ kind: "RDAP", payload: await runRdap(target, addresses) }];
  if (type === "ARCHIVE_URLS") return [{ kind: "ARCHIVE_URLS", payload: await runArchiveLookup(target) }];

  const results: { kind: string; payload: RecordMap }[] = [];
  const dns: RecordMap = {};
  for (const recordType of ["A", "AAAA", "MX", "TXT", "CNAME", "NS"] as const) {
    dns[recordType] = await dnsRecord(target, recordType);
  }
  results.push({ kind: "DNS", payload: dns });

  if (type === "WEB_SECURITY") {
    results.push({ kind: "WEB_SECURITY", payload: { method: "TLS handshake and HTTPS HEAD only; no crawling or payloads" } });
  }
  if (type === "TLS_HEADERS" || type === "WEB_SECURITY") {
    const address = addresses[0];
    if (!address) throw new Error("Target did not resolve to a public address.");
    results.push({ kind: "TLS", payload: await certificate(target, address.address) });
    try {
      results.push({ kind: "HTTP_HEADERS", payload: await headers(target, address.address, address.family) });
    } catch (error) {
      results.push({ kind: "HTTP_HEADERS", payload: { error: error instanceof Error ? error.message : "Request failed" } });
    }
  }
  return results;
}
