"use client";

import { useState } from "react";
import Link from "next/link";
import { Code2, FileText, Fingerprint, Globe2, LockKeyhole, ShieldCheck, Wrench } from "lucide-react";
import JwtInspector from "./jwt-inspector";
import TextConverter from "./text-converter";
import CidrCalculator from "./cidr-calculator";
import HashCalculator from "./hash-calculator";
import HeaderAnalyzer from "./header-analyzer";
import PasswordEstimator from "./password-estimator";
import UrlInspector from "./url-inspector";
import CertificateInspector from "./certificate-inspector";
import PassiveLookup from "./passive-lookup";
import FileScanner from "./file-scanner";

const tools = [
  { id: "jwt", label: "JWT Inspector", icon: LockKeyhole },
  { id: "convert", label: "Encoder & Hasher", icon: Code2 },
  { id: "cidr", label: "CIDR Calculator", icon: Globe2 },
  { id: "hash", label: "Hash Calculator", icon: Fingerprint },
  { id: "headers", label: "Header Analyzer", icon: ShieldCheck },
  { id: "password", label: "Password Strength", icon: LockKeyhole },
  { id: "url", label: "URL Inspector", icon: Code2 },
  { id: "certificate", label: "Certificate Inspector", icon: ShieldCheck },
] as const;

type ToolId = (typeof tools)[number]["id"];

export default function ToolsContent() {
  const [selected, setSelected] = useState<ToolId>("jwt");
  return (
    <div className="mx-auto min-w-0 max-w-6xl p-4 sm:p-6">
      <header className="mb-6">
        <div className="flex items-center gap-2">
          <Wrench size={18} className="text-gray-400" />
          <h1 className="text-lg font-semibold">Tools</h1>
        </div>
        <p className="mt-1 text-sm text-gray-400">Browser utilities and authorized, scope-limited passive checks.</p>
      </header>

      <div className="mb-5 flex flex-wrap items-center gap-3 rounded-lg border border-line bg-panel p-4">
        <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-muted px-2.5 py-1 text-xs font-medium">
          <Fingerprint size={13} />Free (Local)
        </span>
        <span className="text-xs text-gray-400">Local tools do not call the API, upload input, or use credits.</span>
      </div>

      <section className="overflow-hidden rounded-lg border border-line bg-panel">
        <div role="tablist" aria-label="Free browser tools" className="flex flex-wrap border-b border-line">
          {tools.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              id={`tool-tab-${id}`}
              type="button"
              role="tab"
              aria-selected={selected === id}
              aria-controls={`tool-panel-${id}`}
              onClick={() => setSelected(id)}
              className={`inline-flex items-center gap-2 border-b-2 px-4 py-3 text-sm ${
                selected === id ? "border-amber text-gray-100" : "border-transparent text-gray-400 hover:text-gray-100"
              }`}
            >
              <Icon size={15} />{label}
            </button>
          ))}
        </div>
        <div id={`tool-panel-${selected}`} role="tabpanel" aria-labelledby={`tool-tab-${selected}`} className="p-5">
          {selected === "jwt" && <JwtInspector />}
          {selected === "convert" && <TextConverter />}
          {selected === "cidr" && <CidrCalculator />}
          {selected === "hash" && <HashCalculator />}
          {selected === "headers" && <HeaderAnalyzer />}
          {selected === "password" && <PasswordEstimator />}
          {selected === "url" && <UrlInspector />}
          {selected === "certificate" && <CertificateInspector />}
        </div>
      </section>

      <section aria-label="More browser security tools" className="mt-6 rounded-lg border border-line bg-panel p-5">
        <div className="mb-4">
          <h2 className="text-sm font-semibold">More browser security pages</h2>
          <p className="mt-1 text-xs text-gray-500">Local-only reviewers. Inputs stay in your browser; no remote scan is launched.</p>
        </div>
        <div className="grid gap-3 md:grid-cols-3">
          <Link href="/tools/csp-validator" className="rounded-md border border-line p-4 hover:border-amber/40 hover:bg-muted">
            <ShieldCheck size={17} className="text-amber"/>
            <h3 className="mt-3 text-sm font-medium">CSP Policy Validator</h3>
            <p className="mt-1 text-xs leading-5 text-gray-500">Review common unsafe directives and missing browser restrictions.</p>
          </Link>
          <Link href="/tools/security-txt" className="rounded-md border border-line p-4 hover:border-amber/40 hover:bg-muted">
            <FileText size={17} className="text-amber"/>
            <h3 className="mt-3 text-sm font-medium">security.txt Validator</h3>
            <p className="mt-1 text-xs leading-5 text-gray-500">Check contact details and expiration in a pasted disclosure file.</p>
          </Link>
          <Link href="/tools/dns-posture" className="rounded-md border border-line p-4 hover:border-amber/40 hover:bg-muted">
            <Globe2 size={17} className="text-amber"/>
            <h3 className="mt-3 text-sm font-medium">DNS Posture Checker</h3>
            <p className="mt-1 text-xs leading-5 text-gray-500">Review pasted SPF, DMARC, CAA, MTA-STS, TLS-RPT, and DNSSEC data.</p>
          </Link>
        </div>
      </section>

      <section aria-label="In-scope passive tools" className="mt-6 rounded-lg border border-line bg-panel p-5">
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <span className="inline-flex rounded-full border border-line bg-muted px-2.5 py-1 text-xs font-medium">In-Scope Passive</span>
          <span className="text-xs text-gray-400">Remote jobs require a project, allow-scope match, and explicit authorization. Results are saved in scan history.</span>
        </div>
        <PassiveLookup />
      </section>

      <FileScanner />
    </div>
  );
}
