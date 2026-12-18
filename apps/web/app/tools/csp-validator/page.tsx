import type { Metadata } from "next";
import ToolPageShell from "../tool-page-shell";
import CspValidator from "../csp-validator";

export const metadata: Metadata = {
  title: "CSP Policy Validator | CyberScan",
  description: "Review common Content-Security-Policy risks locally in your browser.",
};

export default function CspValidatorPage() {
  return (
    <ToolPageShell
      title="CSP Policy Validator"
      description="Paste a Content-Security-Policy header to review common unsafe directives, missing restrictions, and duplicate rules. Input stays in your browser."
    >
      <CspValidator/>
    </ToolPageShell>
  );
}
