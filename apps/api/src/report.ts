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
  const tool = results.find((result) => result.kind === "EMAIL_SECURITY") ? "EMAIL_SECURITY"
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
    if (!hsts) addFinding("HSTS header missing", "medium", "The target does not advertise HTTP Strict Transport Security.", "Set Strict-Transport-Security with an appropriate max-age and deployment policy.", "strict-transport-security");
    if (!headers["content-security-policy"]) addFinding("Content-Security-Policy missing", "medium", "No CSP header was observed.", "Deploy a restrictive CSP and test with report-only mode before enforcement.", "content-security-policy");
    if (!headers["x-frame-options"] && !headers["content-security-policy"]?.includes("frame-ancestors")) {
      addFinding("Clickjacking defense missing", "low", "Neither X-Frame-Options nor CSP frame-ancestors was observed.", "Add X-Frame-Options or CSP frame-ancestors.", "x-frame-options");
    }
  }
  if (tls && typeof tls === "object" && "authorized" in tls && tls.authorized === false) {
    addFinding("TLS certificate not trusted", "high", "The observed certificate could not be validated.", "Install a valid certificate chain from a trusted certificate authority and verify the hostname.", "TLS certificate", { authorizationError: tls.authorizationError });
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
  const suggestions = [
    "Review all observed endpoints and remove stale DNS or certificate assets.",
    "Adopt security headers through a centralized reverse-proxy configuration.",
    "Validate certificate expiry and automate renewal monitoring.",
  ];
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
