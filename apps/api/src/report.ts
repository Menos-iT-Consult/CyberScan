import type { Finding } from "@cyberscan/shared";
import { randomUUID } from "node:crypto";

export type ReconResult = { kind: string; payload: Record<string, unknown> };

export function parseOutputToFindings(
  scanId: string,
  target: string,
  results: ReconResult[],
): Finding[] {
  const findings: Finding[] = [];
  const http = results.find((result) => result.kind === "HTTP_HEADERS");
  const headers = http?.payload?.headers as Record<string, string> | undefined;
  const tls = results.find((result) => result.kind === "TLS")?.payload;
  const isWebSecurity = results.some((result) => result.kind === "WEB_SECURITY");
  const tool = isWebSecurity ? "WEB_SECURITY"
    : results.find((result) => result.kind === "EMAIL_SECURITY") ? "EMAIL_SECURITY"
      : results.find((result) => result.kind === "RDAP") ? "RDAP_ASN"
        : results.find((result) => result.kind === "ARCHIVE_URLS") ? "ARCHIVE_URLS"
          : "TLS_HEADERS";

  function addFinding(
    title: string,
    severity: Finding["severity"],
    description: string,
    remediation: string,
    location = target,
    evidence?: Record<string, unknown>,
  ) {
    findings.push({
      id: randomUUID(),
      tool,
      title,
      severity,
      location,
      description,
      remediation,
      ...(evidence ? { evidence } : {}),
    });
  }

  if (headers) {
    const hsts = headers["strict-transport-security"];
    const csp = headers["content-security-policy"];
    if (!hsts) {
      addFinding("HSTS header missing", "medium", "The target does not advertise HTTP Strict Transport Security.", "Set Strict-Transport-Security with an appropriate max-age and deployment policy.", "strict-transport-security");
    } else if (isWebSecurity) {
      const maxAge = Number(hsts.match(/(?:^|;)\s*max-age=(\d+)/i)?.[1]);
      if (!Number.isFinite(maxAge) || maxAge < 15_552_000) {
        addFinding("HSTS max-age is short or invalid", "low", "The observed HSTS policy does not provide a valid six-month max-age.", "After confirming HTTPS is reliable for the domain, set an HSTS max-age of at least 15552000 seconds.", "strict-transport-security", { policy: hsts });
      }
      if (!/;\s*includesubdomains(?:\s*;|$)/i.test(hsts)) {
        addFinding("HSTS does not cover subdomains", "low", "The observed HSTS policy omits includeSubDomains.", "Add includeSubDomains only after confirming every subdomain supports HTTPS.", "strict-transport-security", { policy: hsts });
      }
    }

    if (!csp) {
      addFinding("Content-Security-Policy missing", "medium", "No CSP header was observed.", "Deploy a restrictive CSP and test with report-only mode before enforcement.", "content-security-policy");
    } else if (isWebSecurity) {
      const directives = new Map(csp.split(";").map((directive) => {
        const [name, ...values] = directive.trim().split(/\s+/);
        return [name?.toLowerCase() ?? "", values.map((value) => value.toLowerCase())] as const;
      }).filter(([name]) => name));
      const scriptSources = directives.get("script-src") ?? directives.get("default-src") ?? [];
      if (scriptSources.some((source) => source === "'unsafe-inline'" || source === "'unsafe-eval'")) {
        addFinding("CSP allows unsafe script execution sources", "high", "The observed script policy includes unsafe-inline or unsafe-eval.", "Replace unsafe script allowances with nonces or hashes and remove unsafe-eval where possible.", "content-security-policy", { scriptSources });
      }
      if (scriptSources.includes("*")) {
        addFinding("CSP allows scripts from any source", "high", "The observed script source policy contains a wildcard.", "Restrict script-src to trusted origins and prefer nonce- or hash-based policies.", "content-security-policy", { scriptSources });
      }
      if (!directives.has("default-src")) {
        addFinding("CSP default-src directive missing", "low", "The policy does not define a default-src fallback for resource types.", "Define a restrictive default-src policy, then add only the resource-specific exceptions the application needs.", "content-security-policy");
      }
      if (!directives.has("object-src")) {
        addFinding("CSP object-src directive missing", "low", "The policy does not explicitly restrict plugin content.", "Set object-src 'none' unless the application has a documented plugin requirement.", "content-security-policy");
      }
      if (!directives.has("frame-ancestors") && !headers["x-frame-options"]) {
        addFinding("Clickjacking defense missing", "low", "Neither X-Frame-Options nor CSP frame-ancestors was observed.", "Add CSP frame-ancestors or X-Frame-Options to restrict who may embed the site.", "content-security-policy");
      }
    }
    if (isWebSecurity && !headers["x-content-type-options"]?.toLowerCase().includes("nosniff")) {
      addFinding("MIME sniffing protection missing", "low", "The response does not advertise X-Content-Type-Options: nosniff.", "Set X-Content-Type-Options to nosniff for responses with an appropriate Content-Type.", "x-content-type-options");
    }
    if (isWebSecurity && !headers["referrer-policy"]) {
      addFinding("Referrer-Policy missing", "low", "No Referrer-Policy header was observed.", "Set a deliberate Referrer-Policy, such as strict-origin-when-cross-origin, based on application requirements.", "referrer-policy");
    }
    if (isWebSecurity && !headers["permissions-policy"]) {
      addFinding("Permissions-Policy missing", "info", "No Permissions-Policy header was observed.", "Consider restricting browser features the application does not use with a Permissions-Policy.", "permissions-policy");
    }
    if (isWebSecurity && !headers["x-frame-options"] && !csp?.toLowerCase().includes("frame-ancestors")) {
      addFinding("Clickjacking defense missing", "low", "Neither X-Frame-Options nor CSP frame-ancestors was observed.", "Add CSP frame-ancestors or X-Frame-Options to restrict who may embed the site.", "content-security-policy");
    }
    if (!isWebSecurity && !headers["x-frame-options"] && !csp?.toLowerCase().includes("frame-ancestors")) {
      addFinding("Clickjacking defense missing", "low", "Neither X-Frame-Options nor CSP frame-ancestors was observed.", "Add X-Frame-Options or CSP frame-ancestors.", "x-frame-options");
    }
    if (isWebSecurity && (headers.server || headers["x-powered-by"])) {
      addFinding("HTTP response discloses software details", "info", "A response header reveals server or framework information.", "Remove or minimize Server and X-Powered-By header values where operationally practical.", "HTTP response headers", {
        ...(headers.server ? { server: headers.server } : {}),
        ...(headers["x-powered-by"] ? { xPoweredBy: headers["x-powered-by"] } : {}),
      });
    }
  }
  if (tls && typeof tls === "object" && "authorized" in tls && tls.authorized === false) {
    addFinding("TLS certificate not trusted", "high", "The observed certificate could not be validated.", "Install a valid certificate chain from a trusted certificate authority and verify the hostname.", "TLS certificate", { authorizationError: tls.authorizationError });
  }
  if (isWebSecurity && tls && typeof tls === "object" && "validTo" in tls && typeof tls.validTo === "string") {
    const expiresAt = Date.parse(tls.validTo);
    if (Number.isFinite(expiresAt)) {
      const daysUntilExpiry = Math.ceil((expiresAt - Date.now()) / 86_400_000);
      if (daysUntilExpiry < 0) {
        addFinding("TLS certificate expired", "high", "The observed TLS certificate is past its validity end date.", "Renew and deploy the certificate, then verify the complete chain and hostname.", "TLS certificate", { validTo: tls.validTo });
      } else if (daysUntilExpiry <= 30) {
        addFinding("TLS certificate expires soon", "medium", `The observed TLS certificate expires in ${daysUntilExpiry} day(s).`, "Renew the certificate before its expiry and confirm automated renewal is operating correctly.", "TLS certificate", { validTo: tls.validTo, daysUntilExpiry });
      }
    }
    if (isWebSecurity && tls && typeof tls === "object" && "protocol" in tls
      && (tls.protocol === "TLSv1" || tls.protocol === "TLSv1.1")) {
      addFinding("Obsolete TLS protocol negotiated", "high", `The server negotiated ${tls.protocol}, which is obsolete.`, "Configure the server to require TLS 1.2 or newer and verify legacy clients are no longer required.", "TLS protocol", { protocol: tls.protocol });
    }
  }

  const email = results.find((result) => result.kind === "EMAIL_SECURITY")?.payload;
  if (email) {
    const spf = email.spf as { records?: string[]; risk?: string } | undefined;
    const dmarc = email.dmarc as { records?: string[]; policy?: string; risk?: string } | undefined;
    const dkim = email.dkim as { selector?: string; checked?: boolean; records?: string[] } | undefined;
    if (!spf?.records?.length) {
      addFinding("SPF record missing", "medium", "No SPF TXT record was found.", "Publish an SPF policy that lists authorized senders and ends with an intentional enforcement mechanism.", `${target} TXT`, { records: [] });
    } else if (spf.risk === "permissive") {
      addFinding("SPF policy allows all senders", "high", "The SPF record contains a permissive +all mechanism.", "Remove +all and publish a policy that explicitly authorizes legitimate mail sources.", `${target} TXT`, { records: spf.records });
    }
    if (!dmarc?.records?.length) {
      addFinding("DMARC record missing", "medium", "No DMARC TXT record was found.", "Publish a DMARC policy at _dmarc with reporting addresses and a staged enforcement policy.", `_dmarc.${target} TXT`);
    } else if (dmarc.policy === "none") {
      addFinding("DMARC policy is monitoring-only", "low", "The DMARC policy is p=none and does not request quarantine or rejection.", "Review aggregate reports, then consider gradually moving to p=quarantine or p=reject.", `_dmarc.${target} TXT`, { records: dmarc.records });
    }
    if (dkim?.checked && !dkim.records?.length) {
      addFinding("DKIM selector record not found", "medium", `No DKIM TXT record was found for selector ${dkim.selector}.`, "Verify the selector with the mail provider and publish its DKIM public key.", `${dkim.selector}._domainkey.${target}`);
    }
  }

  return findings;
}

export function buildReport(
  scanId: string,
  target: string,
  results: ReconResult[],
  findings = parseOutputToFindings(scanId, target, results),
) {
  const suggestions = findings.length > 0
    ? [...new Set(findings.map((finding) => finding.remediation))]
    : ["No actionable configuration issues were observed by these bounded checks; continue routine security review and certificate monitoring."];
  return {
    id: randomUUID(),
    scanId,
    executiveSummary: `Passive reconnaissance completed for ${target}. ${findings.length} observation(s) require review; no intrusive checks were performed.`,
    assetBreakdown: {
      target,
      dns: results.find((result) => result.kind === "DNS")?.payload ?? {},
      subdomains: (results.find((result) => result.kind === "SUBDOMAINS")?.payload as Record<string, unknown>)?.names ?? [],
      tools: Object.fromEntries(results.filter((result) => result.kind !== "DNS").map(({ kind, payload }) => [kind, payload])),
    },
    findings,
    suggestions,
    researcherNotes: "Authorized passive reconnaissance only.",
    generatedAt: new Date().toISOString(),
  };
}
