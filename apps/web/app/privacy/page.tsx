import type { Metadata } from "next";
import LegalPageShell from "../legal/legal-page-shell";

export const metadata: Metadata = {
  title: "Privacy Policy | CyberScan",
  description: "Learn how CyberScan handles account, project, scan, and API-key data.",
};

export default function PrivacyPage() {
  return (
    <LegalPageShell
      active="privacy"
      title="Privacy Policy"
      intro="This draft explains the categories of information CyberScan processes to provide an authorized security-research workspace. The service operator must identify itself and confirm deployment-specific providers, retention periods, and privacy-request contact details before publishing a final policy."
    >
      <section>
        <h2 className="text-lg font-semibold">1. Information processed</h2>
        <ul className="mt-2 list-disc space-y-2 pl-5 text-sm leading-6 text-gray-400">
          <li><span className="text-gray-300">Account and sign-in data:</span> name, email address, email-verification state, password-authentication data managed by the authentication service, and identity-provider data if an operator-configured Google or GitHub sign-in is used.</li>
          <li><span className="text-gray-300">Session and security data:</span> session identifiers and expiry, and session metadata such as IP address and user-agent when provided by the authentication flow. Security and audit records may include action, time, account, and affected resource.</li>
          <li><span className="text-gray-300">Workspace data:</span> project names, target domains or IP ranges, allow/deny rules, DNS-verification challenges and status, and active-scan settings.</li>
          <li><span className="text-gray-300">Scan data:</span> submitted targets and options, job status, logs, results, findings, reports, and remediation notes. Public reconnaissance checks may disclose the selected target to the DNS resolver or public information source needed to perform that check.</li>
          <li><span className="text-gray-300">API and credits data:</span> API-key name, visible prefix, permission scopes, SHA-256 key hash, creation/revocation/last-use times, and credit-ledger entries. The API secret itself is shown once and is not stored in plaintext.</li>
          <li><span className="text-gray-300">Upload screening data:</span> an uploaded file is temporarily written to an isolated local temporary directory for ClamAV screening. The file is deleted when scanning finishes; the application may retain the screening verdict and associated scan metadata such as the filename, size, and file hash.</li>
        </ul>
      </section>

      <section>
        <h2 className="text-lg font-semibold">2. How information is used</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">Information is used to create and secure accounts, enforce project ownership and scope rules, perform requested checks, stream and retain scan history, manage API credentials and credit reservations, detect abuse, troubleshoot failures, and operate the service. Local browser utilities are intended to process their input in your browser and do not send that input to the API.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">3. Service providers and disclosure</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">To operate CyberScan, the deployment may use hosting, PostgreSQL, Redis/queue, email delivery, configured identity providers, ClamAV, and public DNS or reconnaissance data sources. These providers process data only as needed for their role and under the arrangements made by the operator. The actual provider names, locations, and applicable transfer safeguards depend on deployment configuration and must be listed by the operator. The service is not designed to sell account or scan data.</p>
        <p className="mt-2 text-sm leading-6 text-gray-400">Information may also be disclosed when required by law, to investigate misuse, to protect users or the service, or as part of a business transfer subject to applicable law. Public-source lookups may be visible to the relevant resolver or data provider.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">4. Cookies and local storage</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">The application uses authentication session cookies to keep you signed in. The theme preference is stored in browser local storage. The current application code does not establish an advertising or analytics-cookie preference system; deployment-level scripts and provider behavior should be checked before release.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">5. Retention and deletion</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">Account, project, audit, credit, scan, log, and report records are stored in the application database. Uploaded file bytes are temporary and deleted after screening, but scan metadata and reports may persist. A universal retention schedule and self-service account-deletion workflow are not defined in the current application. The operator must set retention periods, backup-deletion timing, and a working access/correction/deletion request contact before publication.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">6. Security</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">The application uses account sessions, access checks, project scope validation, public-address safeguards, scan-rate limits, audit records, and hashed API keys. File uploads fail closed when malware scanning is unavailable. No internet service can guarantee absolute security; protect account credentials and revoke exposed API keys promptly.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">7. Your choices and privacy rights</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">You can manage your project scopes and revoke API keys in the application. Depending on your location, you may have rights to access, correct, delete, restrict, or object to certain processing, or to complain to a privacy regulator. The identity of the data controller/business, applicable rights process, and privacy-request contact must be supplied by the operator. Do not submit sensitive personal information unless you have determined that doing so is necessary and lawful.</p>
      </section>

      <section>
        <h2 className="text-lg font-semibold">8. Children and policy changes</h2>
        <p className="mt-2 text-sm leading-6 text-gray-400">The operator must define the minimum age and any child-specific protections applicable to the regions where the service is offered. We may update this policy as the service or applicable requirements change; the operator should publish an effective date and notify users of material changes.</p>
      </section>
    </LegalPageShell>
  );
}
