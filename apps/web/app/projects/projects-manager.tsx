"use client";

import { type FormEvent, useCallback, useEffect, useState } from "react";
import { Check, Copy, Globe2, LockKeyhole, Plus, ShieldCheck } from "lucide-react";

type Scope = { id: string; type: string; value: string; enabled: boolean };
type Project = {
  id: string;
  name: string;
  verifiedAt: string | null;
  scopes: Scope[];
  activeScanEnabled?: boolean;
  gates?: { serverEnabled: boolean; dnsVerified: boolean; dnsVerificationFresh: boolean; projectOptIn: boolean; runnerRegistered: boolean };
  gateError?: string;
};
type VerificationChallenge = { domain: string; recordName: string; recordValue: string };

export default function ProjectsManager() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [name, setName] = useState("");
  const [domain, setDomain] = useState("");
  const [includeSubdomains, setIncludeSubdomains] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [challenges, setChallenges] = useState<Record<string, VerificationChallenge>>({});
  const [copyMessages, setCopyMessages] = useState<Record<string, string>>({});
  const [verificationMessages, setVerificationMessages] = useState<Record<string, string>>({});
  const [verificationBusy, setVerificationBusy] = useState<string | null>(null);

  const loadProjects = useCallback(async () => {
    setLoading(true);
    try {
      const response = await fetch("/api/v1/projects");
      if (!response.ok) throw new Error(response.status === 401 ? "Your session expired. Sign in again." : "Could not load projects.");
      const data = await response.json();
      const projectList = data.data as Project[];
      const projectsWithGates = await Promise.all(projectList.map(async (project) => {
        try {
          const gateResponse = await fetch(`/api/v1/projects/${project.id}/active-scan`);
          const gateData = await gateResponse.json();
          if (!gateResponse.ok) throw new Error(gateData.message ?? "Gate status unavailable.");
          return { ...project, activeScanEnabled: gateData.activeScanEnabled as boolean, gates: gateData.gates as Project["gates"] };
        } catch (reason) {
          return { ...project, gateError: reason instanceof Error ? reason.message : "Gate status unavailable." };
        }
      }));
      setProjects(projectsWithGates);
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load projects.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void loadProjects(); }, [loadProjects]);

  async function createProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    const normalizedDomain = domain.trim().toLowerCase().replace(/^\*\./, "");
    const scopes = [
      { type: "ALLOW_DOMAIN", value: normalizedDomain, enabled: true },
      ...(includeSubdomains ? [{ type: "ALLOW_DOMAIN", value: `*.${normalizedDomain}`, enabled: true }] : []),
    ];
    try {
      const response = await fetch("/api/v1/projects", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, scopes }),
      });
      const payload = await response.json();
      if (!response.ok) {
        const detail = payload.message ?? payload.error ?? "Could not create project.";
        throw new Error(typeof detail === "string" ? detail : "Check the project name and target domain.");
      }
      setName("");
      setDomain("");
      setIncludeSubdomains(false);
      await loadProjects();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create project.");
    } finally {
      setSaving(false);
    }
  }

  async function requestVerificationChallenge(projectId: string) {
    setVerificationBusy(projectId);
    setVerificationMessages((current) => ({ ...current, [projectId]: "" }));
    try {
      const response = await fetch(`/api/v1/projects/${projectId}/verification-token`, { method: "POST" });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message ?? "Could not create a DNS challenge.");
      setChallenges((current) => ({ ...current, [projectId]: payload as VerificationChallenge }));
    } catch (reason) {
      setVerificationMessages((current) => ({
        ...current,
        [projectId]: reason instanceof Error ? reason.message : "Could not create a DNS challenge.",
      }));
    } finally {
      setVerificationBusy(null);
    }
  }

  async function verifyProjectDomain(projectId: string) {
    setVerificationBusy(projectId);
    setVerificationMessages((current) => ({ ...current, [projectId]: "" }));
    try {
      const response = await fetch(`/api/v1/projects/${projectId}/verify-domain`, { method: "POST" });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message ?? "Could not verify domain ownership.");
      setVerificationMessages((current) => ({ ...current, [projectId]: "Domain ownership verified." }));
      await loadProjects();
    } catch (reason) {
      setVerificationMessages((current) => ({
        ...current,
        [projectId]: reason instanceof Error ? reason.message : "Could not verify domain ownership.",
      }));
    } finally {
      setVerificationBusy(null);
    }
  }

  async function copyTxtValue(projectId: string, field: "recordName" | "recordValue", value: string) {
    const key = `${projectId}:${field}`;
    try {
      if (!navigator.clipboard?.writeText) throw new Error("Clipboard access is unavailable in this browser.");
      await navigator.clipboard.writeText(value);
      setCopyMessages((current) => ({ ...current, [key]: "Copied" }));
    } catch (reason) {
      setCopyMessages((current) => ({
        ...current,
        [key]: reason instanceof Error ? reason.message : "Could not copy this TXT value.",
      }));
    }
  }

  async function toggleActiveScan(project: Project) {
    setVerificationBusy(project.id);
    setVerificationMessages((current) => ({ ...current, [project.id]: "" }));
    try {
      const response = await fetch(`/api/v1/projects/${project.id}/active-scan`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: !project.activeScanEnabled, confirmAuthorized: true }),
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message ?? payload.code ?? "Could not update active-scan opt-in.");
      setVerificationMessages((current) => ({
        ...current,
        [project.id]: payload.activeScanEnabled ? "Project active-scan opt-in enabled." : "Project active-scan opt-in disabled.",
      }));
      await loadProjects();
    } catch (reason) {
      setVerificationMessages((current) => ({
        ...current,
        [project.id]: reason instanceof Error ? reason.message : "Could not update active-scan opt-in.",
      }));
    } finally {
      setVerificationBusy(null);
    }
  }

  return (
    <div className="min-w-0 p-4 sm:p-6">
      <header className="mb-6"><h1 className="text-lg font-semibold">Projects & scope</h1><p className="text-xs text-gray-500">Projects are private to your account. Define the assets you are authorized to assess.</p></header>
      {error && <p role="alert" className="mb-5 rounded-md border border-rose-500/30 bg-panel p-4 text-sm text-rose-400">{error}</p>}
      <form onSubmit={createProject} className="mb-6 grid gap-4 rounded-lg border border-line bg-panel p-5 md:grid-cols-[1fr_1fr_auto] md:items-end">
        <label className="text-sm text-gray-400">Project name<input required minLength={2} maxLength={80} value={name} onChange={(event) => setName(event.target.value)} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 text-gray-100" placeholder="Production website" /></label>
        <label className="text-sm text-gray-400">Authorized exact domain<input required value={domain} onChange={(event) => setDomain(event.target.value)} pattern="([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}" title="Enter a domain such as example.com" className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-gray-100" placeholder="example.com" /></label>
        <button disabled={saving} className="flex items-center justify-center gap-2 rounded-md bg-amber px-4 py-2.5 text-sm font-semibold text-amber-contrast hover:bg-amber-hover disabled:opacity-50"><Plus size={16}/>{saving ? "Creating…" : "Create project"}</button>
        <label className="flex items-center gap-2 text-xs text-gray-400 md:col-span-2"><input type="checkbox" checked={includeSubdomains} onChange={(event) => setIncludeSubdomains(event.target.checked)} className="accent-amber" />I am authorized to include all subdomains (*.domain)</label>
      </form>

      <div className="space-y-4">
        {loading ? <div className="rounded-lg border border-line bg-panel p-6 text-sm text-gray-500">Loading your projects…</div> :
          projects.length === 0 ? <div className="grid min-h-56 place-items-center rounded-lg border border-line bg-panel text-center"><div><Globe2 className="mx-auto text-gray-600" size={28}/><p className="mt-3 text-sm text-gray-400">No projects yet</p><p className="mt-1 text-xs text-gray-600">Create a project to store its authorization scope.</p></div></div> :
            projects.map((project) => <article key={project.id} className="rounded-lg border border-line bg-panel">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line p-4 sm:p-5"><div className="flex min-w-0 items-center gap-3"><div className="grid size-10 shrink-0 place-items-center rounded-md bg-muted"><Globe2 className="text-gray-300" size={18}/></div><div className="min-w-0"><h2 className="break-words text-sm font-medium">{project.name}</h2><p className="mt-1 text-xs text-gray-500">{project.scopes.length} scope rule{project.scopes.length === 1 ? "" : "s"}</p></div></div><span className={`flex shrink-0 items-center gap-1 rounded-full px-2 py-1 text-xs ${project.verifiedAt ? "bg-emerald/10 text-emerald" : "bg-muted text-gray-400"}`}><ShieldCheck size={12}/>{project.verifiedAt ? "DNS verified" : "Not verified"}</span></div>
              <div className="space-y-3 border-b border-line p-4 sm:p-5">
                <div className="flex items-center gap-2 text-xs font-medium text-gray-300"><LockKeyhole size={13}/>Active scan gates</div>
                <div className="flex flex-wrap gap-2">
                  {project.gateError
                    ? <span className="rounded-full border border-rose-500/30 px-2.5 py-1 text-xs text-rose-400">Gate status unavailable</span>
                    : project.gates ? <>
                      {!project.gates.serverEnabled && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">Server Flag disabled</span>}
                      {!project.gates.dnsVerified && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">DNS TXT required</span>}
                      {project.gates.dnsVerified && !project.gates.dnsVerificationFresh && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">DNS verification expired</span>}
                      {!project.gates.projectOptIn && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">Project Opt-In required</span>}
                      {!project.gates.runnerRegistered && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">No active runner registered</span>}
                      {project.gates.serverEnabled && project.gates.dnsVerified && project.gates.dnsVerificationFresh && project.gates.projectOptIn && project.gates.runnerRegistered && <span className="rounded-full border border-emerald/30 px-2.5 py-1 text-xs text-emerald">Active scan gates ready</span>}
                    </> : <span className="rounded-full border border-line px-2.5 py-1 text-xs text-gray-500">Checking gate status…</span>}
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <button type="button" disabled={verificationBusy === project.id || (!project.activeScanEnabled && (!project.gates?.serverEnabled || !project.gates.dnsVerified || !project.gates.dnsVerificationFresh))} onClick={() => void toggleActiveScan(project)} className="rounded-md border border-line px-3 py-2 text-xs text-gray-300 hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50">
                    {verificationBusy === project.id ? "Saving…" : project.activeScanEnabled ? "Disable project opt-in" : "Enable project opt-in"}
                  </button>
                  <span className="text-xs text-gray-600">Opt-in never overrides scope, SSRF, DNS freshness, server policy, or runner availability.</span>
                </div>
                {verificationMessages[project.id] && <p role="status" className="text-xs text-gray-400">{verificationMessages[project.id]}</p>}
              </div>
              <ul className="space-y-2 p-4 sm:p-5">{project.scopes.map((scope) => <li key={scope.id} className="flex min-w-0 flex-wrap items-center justify-between gap-2 rounded-md border border-line px-3 py-2 font-mono text-xs"><span className="min-w-0 break-all">{scope.value}</span><span className={`shrink-0 ${scope.type.startsWith("ALLOW") ? "text-emerald" : "text-rose-400"}`}>{scope.type.replace("_", " ")}</span></li>)}</ul>
              {!project.verifiedAt && <div className="border-t border-line p-4 sm:p-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div><h3 className="text-sm font-medium">DNS TXT ownership verification</h3><p className="mt-1 text-xs text-gray-500">Prove control of an exact allowed domain with a DNS TXT record. Verification alone does not enable active scanning.</p></div>
                  {!challenges[project.id] && <button type="button" disabled={verificationBusy === project.id} onClick={() => void requestVerificationChallenge(project.id)} className="rounded-md border border-line px-3 py-2 text-xs text-gray-300 hover:bg-muted disabled:opacity-50">{verificationBusy === project.id ? "Loading…" : "Get TXT record"}</button>}
                </div>
                {challenges[project.id] && <div className="mt-4 rounded-md border border-line bg-ink p-3">
                  <p className="text-xs leading-5 text-gray-400">Add this TXT record to DNS, wait for it to propagate, then verify:</p>
                  <dl className="mt-3 space-y-3 text-xs">
                    <div>
                      <dt className="text-gray-400">Record name</dt>
                      <dd className="mt-1 flex min-w-0 items-start gap-2">
                        <span className="min-w-0 flex-1 break-all font-mono text-gray-100">{challenges[project.id].recordName}</span>
                        <button type="button" onClick={() => void copyTxtValue(project.id, "recordName", challenges[project.id].recordName)} aria-label="Copy TXT record name" title="Copy TXT record name" className="inline-flex shrink-0 items-center gap-1 rounded border border-line px-2 py-1 text-gray-300 hover:bg-muted hover:text-white">
                          {copyMessages[`${project.id}:recordName`] === "Copied" ? <Check size={13} aria-hidden="true"/> : <Copy size={13} aria-hidden="true"/>}
                          <span>Copy</span>
                        </button>
                      </dd>
                      {copyMessages[`${project.id}:recordName`] && <p role="status" className="mt-1 text-xs text-gray-300">{copyMessages[`${project.id}:recordName`]}</p>}
                    </div>
                    <div>
                      <dt className="text-gray-400">TXT value</dt>
                      <dd className="mt-1 flex min-w-0 items-start gap-2">
                        <span className="min-w-0 flex-1 break-all font-mono text-gray-100">{challenges[project.id].recordValue}</span>
                        <button type="button" onClick={() => void copyTxtValue(project.id, "recordValue", challenges[project.id].recordValue)} aria-label="Copy TXT value" title="Copy TXT value" className="inline-flex shrink-0 items-center gap-1 rounded border border-line px-2 py-1 text-gray-300 hover:bg-muted hover:text-white">
                          {copyMessages[`${project.id}:recordValue`] === "Copied" ? <Check size={13} aria-hidden="true"/> : <Copy size={13} aria-hidden="true"/>}
                          <span>Copy</span>
                        </button>
                      </dd>
                      {copyMessages[`${project.id}:recordValue`] && <p role="status" className="mt-1 text-xs text-gray-300">{copyMessages[`${project.id}:recordValue`]}</p>}
                    </div>
                  </dl>
                  <button type="button" disabled={verificationBusy === project.id} onClick={() => void verifyProjectDomain(project.id)} className="mt-4 rounded-md bg-amber px-3 py-2 text-xs font-medium text-amber-contrast hover:bg-amber-hover disabled:opacity-50">{verificationBusy === project.id ? "Checking DNS…" : "Verify DNS record"}</button>
                </div>}
                {verificationMessages[project.id] && <p role="status" className="mt-3 text-xs text-gray-400">{verificationMessages[project.id]}</p>}
              </div>}
            </article>)}
      </div>
    </div>
  );
}
