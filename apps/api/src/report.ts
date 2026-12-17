import type { Finding } from "@cyberscan/shared";

export function buildReport(scanId: string, target: string, results: Array<{ kind: string; payload: Record<string, unknown> }>) {
  const findings: Finding[] = [];
  const http = results.find((result) => result.kind === "HTTP_HEADERS");
  const headers = http?.payload?.headers as Record<string, string> | undefined;
  const tls = results.find((result) => result.kind === "TLS")?.payload;

  if (headers) {
    const hsts = headers["strict-transport-security"];
    if (!hsts) findings.push({
      id: crypto.randomUUID(), title: "HSTS header missing", severity: "medium",
      description: "The target does not advertise HTTP Strict Transport Security.",
      remediation: "Set Strict-Transport-Security with an appropriate max-age, includeSubDomains, and preloading policy.",
    });
    if (!headers["content-security-policy"]) findings.push({
      id: crypto.randomUUID(), title: "Content-Security-Policy missing", severity: "medium",
      description: "No CSP header was observed.",
      remediation: "Deploy a restrictive CSP and test with report-only mode before enforcement.",
    });
    if (!headers["x-frame-options"] && !headers["content-security-policy"]?.includes("frame-ancestors")) findings.push({
      id: crypto.randomUUID(), title: "Clickjacking defense missing", severity: "low",
      description: "Neither X-Frame-Options nor CSP frame-ancestors was observed.",
      remediation: "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
    });
  }
  if (tls && typeof tls === "object" && "authorized" in tls && tls.authorized === false) findings.push({
    id: crypto.randomUUID(), title: "TLS certificate not trusted", severity: "high",
    description: "The observed certificate could not be validated.",
    remediation: "Install a valid certificate chain from a trusted certificate authority and verify the hostname.",
  });

  const suggestions = [
    "Review all observed endpoints and remove stale DNS or certificate assets.",
    "Adopt security headers through a centralized reverse-proxy configuration.",
    "Validate certificate expiry and automate renewal monitoring.",
  ];
  return {
    id: crypto.randomUUID(),
    scanId,
    executiveSummary: `Passive reconnaissance completed for ${target}. ${findings.length} observation(s) require review; no intrusive checks were performed.`,
    assetBreakdown: {
      target,
      dns: results.find((result) => result.kind === "DNS")?.payload ?? {},
      subdomains: (results.find((result) => result.kind === "SUBDOMAINS")?.payload as Record<string, unknown>)?.names ?? [],
    },
    findings,
    suggestions,
    researcherNotes: "Authorized passive reconnaissance only.",
    generatedAt: new Date().toISOString(),
  };
}
