"use client";

import { useState } from "react";
import { Code2, Fingerprint, Globe2, LockKeyhole, ShieldCheck, Wrench } from "lucide-react";
import JwtInspector from "./jwt-inspector";
import TextConverter from "./text-converter";
import CidrCalculator from "./cidr-calculator";

const tools = [
  { id: "jwt", label: "JWT Inspector", icon: LockKeyhole },
  { id: "convert", label: "Encoder & Hasher", icon: Code2 },
  { id: "cidr", label: "CIDR Calculator", icon: Globe2 },
] as const;

type ToolId = (typeof tools)[number]["id"];

const upcomingAccess = [
  ["In-Scope Passive", "Future remote lookups will require an authorized project scope."],
  ["Repo Auth", "Repository scans will require explicit source access authorization."],
  ["DNS Verified Only", "Deep scans will require domain ownership verification."],
] as const;

export default function ToolsContent() {
  const [selected, setSelected] = useState<ToolId>("jwt");
  return (
    <div className="mx-auto max-w-6xl p-6">
      <header className="mb-6">
        <div className="flex items-center gap-2">
          <Wrench size={18} className="text-gray-400" />
          <h1 className="text-lg font-semibold">Researcher tools</h1>
        </div>
        <p className="mt-1 text-sm text-gray-400">Local-only utilities for token inspection, encoding, and IP scope math.</p>
      </header>

      <div className="mb-5 flex flex-wrap items-center gap-3 rounded-lg border border-line bg-panel p-4">
        <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-muted px-2.5 py-1 text-xs font-medium">
          <Fingerprint size={13} />Free (Local)
        </span>
        <span className="text-xs text-gray-400">Runs in this browser only. No API calls, uploads, or credit use.</span>
      </div>

      <section className="overflow-hidden rounded-lg border border-line bg-panel">
        <div role="tablist" aria-label="Browser utilities" className="flex flex-wrap border-b border-line">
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
        </div>
      </section>

      <section aria-labelledby="access-gates-heading" className="mt-6 rounded-lg border border-line bg-panel p-5">
        <div className="flex items-start gap-3">
          <ShieldCheck size={18} className="mt-0.5 text-gray-400" />
          <div className="min-w-0">
            <h2 id="access-gates-heading" className="text-sm font-medium">Access labels for future remote tools</h2>
            <p className="mt-1 text-xs text-gray-400">These are planned gates, not tools available in this browser-only phase.</p>
            <div className="mt-4 grid gap-3 md:grid-cols-3">
              {upcomingAccess.map(([label, description]) => (
                <article key={label} className="rounded-md border border-line bg-ink p-3">
                  <span className="inline-flex rounded-full border border-line bg-muted px-2 py-1 text-xs">{label}</span>
                  <p className="mt-2 text-xs leading-5 text-gray-400">{description}</p>
                </article>
              ))}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
