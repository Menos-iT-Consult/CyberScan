import type { Metadata } from "next";
import ToolPageShell from "../tool-page-shell";
import SecurityTxtValidator from "../security-txt-validator";

export const metadata: Metadata = {
  title: "security.txt Validator | CyberScan",
  description: "Validate required fields and expiration in a security.txt file locally.",
};

export default function SecurityTxtPage() {
  return (
    <ToolPageShell
      title="security.txt Validator"
      description="Check a pasted security.txt file for Contact fields and a valid, future Expires timestamp. Validation is local and does not fetch your site."
    >
      <SecurityTxtValidator/>
    </ToolPageShell>
  );
}
