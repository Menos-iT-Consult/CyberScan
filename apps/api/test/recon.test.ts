import assert from "node:assert/strict";
import test from "node:test";
import { parseArchiveRows } from "../src/recon.js";
import { buildReport } from "../src/report.js";
import { getScanCost } from "../src/scan-cost.js";

test("scan pricing only enables the approved passive tools", () => {
  assert.equal(getScanCost("DNS"), 1);
  assert.equal(getScanCost("EMAIL_SECURITY"), 1);
  assert.equal(getScanCost("RDAP_ASN"), 1);
  assert.equal(getScanCost("TLS_HEADERS"), 2);
  assert.equal(getScanCost("WEB_SECURITY"), 3);
  assert.equal(getScanCost("ARCHIVE_URLS"), 2);
  assert.equal(getScanCost("DEEP"), null);
});

test("archive results are bounded and restricted to the requested domain", () => {
  const rows: unknown[][] = [["original", "timestamp"]];
  for (let index = 0; index < 205; index += 1) {
    rows.push([`https://www.example.com/page-${index}`, `2024${String(index).padStart(8, "0")}`]);
  }
  rows.push(["https://example.com.evil.test/outside", "20240101000000"]);
  rows.push(["https://evil-example.com/outside", "20240101000000"]);

  const result = parseArchiveRows(rows, "example.com");
  assert.equal(result.urls.length, 200);
  assert.equal(result.truncated, true);
  assert.ok(result.urls.every(({ url }) => new URL(url).hostname === "www.example.com"));
});

test("email findings preserve the tool and DNS location in generated reports", () => {
  const report = buildReport("scan-id", "example.com", [{
    kind: "EMAIL_SECURITY",
    payload: {
      spf: { records: ["v=spf1 +all"], risk: "permissive" },
      dmarc: { records: ["v=DMARC1; p=none"], policy: "none" },
      dkim: { checked: true, selector: "selector1", records: [] },
    },
  }]);

  assert.equal(report.findings.length, 3);
  assert.ok(report.findings.every((finding) => finding.tool === "EMAIL_SECURITY"));
  assert.deepEqual(report.findings.map((finding) => finding.location), [
    "example.com TXT",
    "_dmarc.example.com TXT",
    "selector1._domainkey.example.com",
  ]);
});

test("verified web security findings generate targeted suggestions from bounded observations", () => {
  const report = buildReport("scan-id", "example.com", [
    { kind: "WEB_SECURITY", payload: { method: "TLS handshake and HTTPS HEAD only" } },
    { kind: "TLS", payload: { authorized: true, protocol: "TLSv1.1", validTo: new Date(Date.now() + 20 * 86_400_000).toISOString() } },
    {
      kind: "HTTP_HEADERS",
      payload: {
        headers: {
          "strict-transport-security": "max-age=3600",
          "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
          server: "example-server",
        },
      },
    },
  ]);

  assert.ok(report.findings.some((finding) => finding.tool === "WEB_SECURITY" && finding.title === "CSP allows unsafe script execution sources"));
  assert.ok(report.findings.some((finding) => finding.title === "TLS certificate expires soon"));
  assert.ok(report.findings.some((finding) => finding.title === "Obsolete TLS protocol negotiated"));
  assert.ok(report.suggestions.includes("Renew the certificate before its expiry and confirm automated renewal is operating correctly."));
  assert.ok(report.suggestions.every((suggestion) => report.findings.some((finding) => finding.remediation === suggestion)));
});
