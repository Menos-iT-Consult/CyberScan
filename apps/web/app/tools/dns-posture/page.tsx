import type { Metadata } from "next";
import ToolPageShell from "../tool-page-shell";
import DnsPostureChecker from "../dns-posture-checker";

export const metadata: Metadata = {
  title: "DNS Posture Checker | CyberScan",
  description: "Review pasted SPF, DMARC, CAA, MTA-STS, TLS-RPT, and DNSSEC details locally.",
};

export default function DnsPosturePage() {
  return (
    <ToolPageShell
      title="DNS Posture Checker"
      description="Review pasted email and certificate-related DNS record values and a DNSSEC status you have already verified. This page does not query DNS."
    >
      <DnsPostureChecker/>
    </ToolPageShell>
  );
}
