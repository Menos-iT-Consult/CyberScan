import type { Metadata } from "next";
import LegalPageShell from "../legal/legal-page-shell";

export const metadata: Metadata = {
  title: "Terms of Use | CyberScan",
  description: "Terms for using CyberScan’s authorized cybersecurity reconnaissance service.",
};

export default function TermsPage() {
  return (
    <LegalPageShell
      active="terms"
      title="Terms of Use"
      intro="These terms describe the conditions for using CyberScan, an account-based workspace for authorized, scope-limited security reconnaissance. By accessing or using the service, you agree to follow these terms and all applicable laws."
    >
      <section>
        <h2 className="text-lg font-semibold">1. The service and these terms</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">“CyberScan,” “we,” or “the service” refers to the CyberScan application and its related APIs, tools, reports, and documentation, operated by the service operator. The operator’s legal name, address, and contact details must be supplied before public launch. These terms apply to your account and anyone who uses the service through credentials you control.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">2. Authorized use and scope</h2>
        <ul className="mt-2 list-disc space-y-2 pl-5 text-sm leading-6 text-gray-400">
          <li>Use the service only for systems you own or for which you have current, explicit authorization from the owner. You are responsible for obtaining and retaining that authorization.</li>
          <li>Every remote check must stay within the project’s enabled allow rules and must respect deny rules, safety checks, rate limits, and other technical restrictions.</li>
          <li>DNS verification demonstrates control of a DNS record; it does not by itself establish permission to test every asset associated with a domain.</li>
          <li>Do not use the service to access, disrupt, degrade, bypass controls on, or collect data from an unauthorized system; do not evade scope checks, SSRF protections, rate limits, or active-scan gates.</li>
          <li>Active checks are default-deny and may run only when the deployment enables them and all project, ownership, scope, and runner requirements pass. A user prompt or API key cannot override those controls.</li>
        </ul>
      </section>

      <section>
        <h2 className="text-lg font-semibold">3. Accounts and credentials</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">Provide accurate account information and protect your password, session, and API keys. API keys are shown only once at creation. Grant them only the permissions needed, keep them confidential, and revoke them promptly if exposed. You are responsible for activity performed through your account unless applicable law says otherwise. Do not share access with people who are not authorized to act for you.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">4. Scans, results, and uploads</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">Scan outputs are informational and may be incomplete, delayed, or inaccurate; they are not a certification, guarantee of security, or substitute for professional review. Validate findings before relying on them. Remote checks may query public DNS, registration, routing, certificate-transparency, or other public information sources depending on the selected tool.</p>
        <p className="mt-2 text-sm leading-6 text-gray-400">Only upload files you are authorized to submit. Uploaded files are temporarily held for malware screening before further use, and the service rejects uploads if scanning is disabled or unavailable. Do not upload unlawful material, sensitive personal data, or secrets unless you have a lawful basis and accept the associated risk.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">5. Credits and payment</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">The service may reserve credits for queued checks and return them when an internal processing failure requires a refund. Credits are an internal service measure, are not money, and are not transferable. Paid subscriptions, payment processing, and credit purchases are not currently enabled in this deployment; do not treat a displayed credit balance as a promise of purchasable service. If those features are introduced, their additional terms and prices will be presented before purchase.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">6. Your content and service operation</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">You retain your rights in data you submit. You grant the operator a limited permission to receive, store, process, and transmit that data as needed to provide, secure, and support the service and its requested checks. You must not submit data that you do not have the right to use in this way.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">7. Availability, suspension, and changes</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">Features may be changed, limited, or unavailable, including for maintenance, safety, legal compliance, or abuse prevention. We may suspend or restrict access where reasonably necessary to protect the service, users, or third parties, or where use violates these terms. We will update these terms when material changes are made; the operator should provide an effective date and a method to notify users before treating a revision as binding.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">8. Disclaimers and liability</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">To the extent permitted by law, the service is provided “as is” and “as available,” without warranties that checks will be uninterrupted, complete, or error-free. Nothing in these terms excludes liability that cannot lawfully be excluded. Any additional warranty exclusions, liability limits, and consumer-rights language must be reviewed and completed for the operator’s jurisdiction before publication.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">9. Governing law and contact</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">The governing law, venue, legal notice address, and service-operator contact have not been specified in the application and must be completed by the operator before these terms are used as a final agreement.</p>
      </section>
    </LegalPageShell>
  );
}
