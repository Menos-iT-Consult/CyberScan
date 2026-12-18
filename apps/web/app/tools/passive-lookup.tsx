"use client";

import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { Activity, LoaderCircle, LockKeyhole, ShieldCheck } from "lucide-react";

type LookupType = "EMAIL_SECURITY" | "RDAP_ASN" | "ARCHIVE_URLS" | "TLS_HEADERS" | "WEB_SECURITY";
type Project = { id: string; name: string };
type GateStatus = { gates: { dnsVerified: boolean; dnsVerificationFresh: boolean } };

const lookupTools: Array<{ type: LookupType; label: string; cost: number; description: string; targetLabel: string; placeholder: string }> = [
  { type: "EMAIL_SECURITY", label: "Email security", cost: 1, description: "Review SPF and DMARC policy and check an optional DKIM selector. Selector discovery is not performed.", targetLabel: "In-scope domain", placeholder: "example.com" },
  { type: "RDAP_ASN", label: "RDAP / ASN", cost: 1, description: "Retrieve public registration data for an in-scope domain or public IP address.", targetLabel: "In-scope domain or public IP", placeholder: "example.com or 203.0.113.8" },
  { type: "ARCHIVE_URLS", label: "Archive URLs", cost: 2, description: "Collect a bounded list of historical URLs from the Internet Archive. The target server is not contacted.", targetLabel: "In-scope domain", placeholder: "example.com" },
  { type: "TLS_HEADERS", label: "TLS & headers", cost: 2, description: "Read the TLS certificate and HTTP response headers of an in-scope host using a pinned public address.", targetLabel: "In-scope domain", placeholder: "example.com" },
  { type: "WEB_SECURITY", label: "Verified web posture", cost: 3, description: "DNS TXT-verified posture review using DNS lookups, a TLS handshake, and one HTTPS HEAD request. No crawling, fuzzing, or exploit payloads.", targetLabel: "Verified in-scope domain", placeholder: "example.com" },
];

export default function PassiveLookup() {
  const router = useRouter();
  const [selected, setSelected] = useState<LookupType>("EMAIL_SECURITY");
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState("");
  const [target, setTarget] = useState("");
  const [dkimSelector, setDkimSelector] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [loadingProjects, setLoadingProjects] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [gateStatus, setGateStatus] = useState<GateStatus | null>(null);
  const [gateStatusError, setGateStatusError] = useState("");
  const idempotencyKey = useRef<string | null>(null);
  const tool = lookupTools.find((item) => item.type === selected) ?? lookupTools[0];
  const dnsTxtReady = Boolean(gateStatus?.gates.dnsVerified && gateStatus.gates.dnsVerificationFresh);

  const loadProjects = useCallback(async () => {
    try {
      const response = await fetch("/api/v1/projects");
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message ?? "Could not load projects.");
      const data = payload.data as Project[];
      setProjects(data);
      setProjectId((current) => current || data[0]?.id || "");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load projects.");
    } finally {
      setLoadingProjects(false);
    }
  }, []);

  useEffect(() => { void loadProjects(); }, [loadProjects]);

  useEffect(() => {
    if (!projectId) {
      setGateStatus(null);
      return;
    }
    let active = true;
    setGateStatus(null);
    setGateStatusError("");
    void fetch(`/api/v1/projects/${projectId}/active-scan`)
      .then(async (response) => {
        const payload = await response.json();
        if (!response.ok) throw new Error(payload.message ?? "Could not read project DNS verification status.");
        if (active) setGateStatus(payload as GateStatus);
      })
      .catch((reason: unknown) => {
        if (active) setGateStatusError(reason instanceof Error ? reason.message : "Could not read project DNS verification status.");
      });
    return () => { active = false; };
  }, [projectId]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    try {
      const response = await fetch("/api/v1/scans", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Idempotency-Key": idempotencyKey.current ?? (idempotencyKey.current = crypto.randomUUID()),
        },
        body: JSON.stringify({
          projectId,
          target: target.trim(),
          type: selected,
          ...(selected === "EMAIL_SECURITY" && dkimSelector.trim() ? { options: { dkimSelector: dkimSelector.trim() } } : {}),
          authorization: { authorized: true, acceptedTermsAt: new Date().toISOString() },
        }),
      });
      const payload = await response.json();
      if (!response.ok) {
        if (response.status !== 503) idempotencyKey.current = null;
        throw new Error(payload.message ?? payload.error ?? "Could not queue this lookup.");
      }
      idempotencyKey.current = null;
      router.push(`/dashboard/scans/${payload.jobId}`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not queue this lookup.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div>
      <div className="mb-3 flex items-center gap-2"><Activity size={17} className="text-gray-400"/><h2 className="text-sm font-medium">Authorized passive lookups</h2></div>
      <p className="mb-4 text-xs leading-5 text-gray-400">These remote checks are authenticated, scoped to a project, read-only, and credit-priced. Every launch requires your explicit authorization.</p>
      <div role="tablist" aria-label="Passive lookup tools" className="mb-5 flex flex-wrap border-b border-line">
        {lookupTools.map((item) => <button key={item.type} type="button" role="tab" id={`passive-tab-${item.type}`} aria-selected={selected === item.type} aria-controls="passive-tool-panel" onClick={() => { idempotencyKey.current = null; setSelected(item.type); setError(""); }} className={`border-b-2 px-3 py-2.5 text-xs ${selected === item.type ? "border-amber text-gray-100" : "border-transparent text-gray-400 hover:text-gray-100"}`}>{item.label} · {item.cost} credit{item.cost === 1 ? "" : "s"}</button>)}
      </div>
      <div id="passive-tool-panel" role="tabpanel" aria-labelledby={`passive-tab-${selected}`}>
        <p className="mb-4 text-xs leading-5 text-gray-400">{tool.description}</p>
        {selected === "WEB_SECURITY" && <div className="mb-4 space-y-2"><span className="inline-flex items-center gap-1.5 rounded-full border border-amber/30 px-2.5 py-1 text-[11px] font-medium text-amber"><LockKeyhole size={12}/>DNS Verified Only</span><p role="status" className="rounded-md border border-amber/20 bg-amber/5 px-3 py-2 text-xs text-amber">{gateStatusError || (dnsTxtReady ? "Fresh DNS TXT ownership verification confirmed." : "DNS TXT ownership verification must be completed and fresh for the selected project.")}</p></div>}
        <form onSubmit={submit} className="space-y-4">
          <label className="block text-xs text-gray-400">Project
            <select required value={projectId} disabled={loadingProjects || projects.length === 0} onChange={(event) => { idempotencyKey.current = null; setProjectId(event.target.value); }} className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 text-sm text-gray-100">
              {projects.length === 0 && <option value="">{loadingProjects ? "Loading projects…" : "Create a project first"}</option>}
              {projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
            </select>
          </label>
          <label className="block text-xs text-gray-400">{tool.targetLabel}
            <input required value={target} onChange={(event) => { idempotencyKey.current = null; setTarget(event.target.value); }} maxLength={253} autoComplete="off" spellCheck={false} className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-sm text-gray-100" placeholder={tool.placeholder}/>
          </label>
          {selected === "EMAIL_SECURITY" && <label className="block text-xs text-gray-400">Optional DKIM selector
            <input value={dkimSelector} onChange={(event) => { idempotencyKey.current = null; setDkimSelector(event.target.value); }} maxLength={63} pattern="[A-Za-z0-9_-]+" autoComplete="off" spellCheck={false} className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-sm text-gray-100" placeholder="selector1"/>
            <span className="mt-1 block text-gray-500">Enter a selector published by the domain owner. No selector guessing is performed.</span>
          </label>}
          <label className="flex items-start gap-2 text-xs leading-5 text-gray-400">
            <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} className="mt-1 accent-amber"/>
            <span className="flex items-start gap-1.5"><ShieldCheck size={14} className="mt-0.5 shrink-0"/>I am authorized to assess this target and it is included in this project&apos;s allow scope.</span>
          </label>
          {error && <p role="alert" className="rounded-md border border-rose-400/30 p-3 text-sm text-rose-400">{error}</p>}
          <button type="submit" disabled={submitting || !projectId || !authorized || (selected === "WEB_SECURITY" && !dnsTxtReady)} className="inline-flex items-center gap-2 rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover disabled:cursor-not-allowed disabled:opacity-50">{submitting && <LoaderCircle size={15} className="animate-spin"/>}Queue {tool.label} · {tool.cost} credit{tool.cost === 1 ? "" : "s"}</button>
        </form>
      </div>
    </div>
  );
}
