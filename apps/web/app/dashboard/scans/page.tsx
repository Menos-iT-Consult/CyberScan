"use client";

import Link from "next/link";
import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { Activity, CircleDollarSign, ExternalLink, LoaderCircle, LockKeyhole, Radar } from "lucide-react";

type Project = { id: string; name: string };
type GateStatus = {
  gates: { serverEnabled: boolean; dnsVerified: boolean; dnsVerificationFresh: boolean; projectOptIn: boolean; runnerRegistered: boolean };
};
type Scan = {
  id: string;
  projectId: string;
  project: { name: string };
  target: string;
  type: "DNS" | "TLS_HEADERS" | "WEB_SECURITY" | "EMAIL_SECURITY" | "RDAP_ASN" | "ARCHIVE_URLS" | "FILE_SCAN";
  status: string;
  createdAt: string;
  report: { executiveSummary: string } | null;
};

const statusClass: Record<string, string> = {
  QUEUED: "text-amber",
  RUNNING: "text-amber",
  SUCCEEDED: "text-emerald",
  FAILED: "text-rose-400",
  CANCELLED: "text-gray-500",
};

function getScanLabel(type: Scan["type"]) {
  switch (type) {
    case "DNS": return "DNS · 1 credit";
    case "TLS_HEADERS": return "TLS & headers · 2 credits";
    case "WEB_SECURITY": return "Verified web security · 3 credits";
    case "EMAIL_SECURITY": return "Email security · 1 credit";
    case "RDAP_ASN": return "RDAP / ASN · 1 credit";
    case "ARCHIVE_URLS": return "Archive URLs · 2 credits";
    case "FILE_SCAN": return "Malware screening · 1 credit";
  }
}

export default function ScansPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [projectId, setProjectId] = useState("");
  const [target, setTarget] = useState("");
  const [type, setType] = useState<"DNS" | "TLS_HEADERS" | "WEB_SECURITY">("DNS");
  const [authorized, setAuthorized] = useState(false);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [gateStatus, setGateStatus] = useState<GateStatus | null>(null);
  const [gateStatusError, setGateStatusError] = useState("");
  const idempotencyKey = useRef<string | null>(null);
  const dnsTxtReady = Boolean(gateStatus?.gates.dnsVerified && gateStatus.gates.dnsVerificationFresh);

  const refresh = useCallback(async () => {
    try {
      const [projectResponse, scanResponse] = await Promise.all([
        fetch("/api/v1/projects"),
        fetch("/api/v1/scans"),
      ]);
      if (!projectResponse.ok || !scanResponse.ok) {
        if (projectResponse.status === 401 || scanResponse.status === 401) throw new Error("Your session expired. Sign in again.");
        throw new Error("Could not load projects or scan history.");
      }
      const [projectData, scanData] = await Promise.all([projectResponse.json(), scanResponse.json()]);
      const nextProjects = projectData.data as Project[];
      setProjects(nextProjects);
      setScans(scanData.data as Scan[]);
      setProjectId((current) => current || nextProjects[0]?.id || "");
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load scan data.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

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
        if (!response.ok) throw new Error(payload.message ?? "Could not read active-scan gate status.");
        if (active) setGateStatus(payload as GateStatus);
      })
      .catch((reason: unknown) => {
        if (active) setGateStatusError(reason instanceof Error ? reason.message : "Could not read active-scan gate status.");
      });
    return () => { active = false; };
  }, [projectId]);

  async function launchScan(event: FormEvent<HTMLFormElement>) {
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
          target,
          type,
          authorization: { authorized: true, acceptedTermsAt: new Date().toISOString() },
        }),
      });
      const payload = await response.json();
      if (!response.ok) {
        if (response.status !== 503) idempotencyKey.current = null;
        throw new Error(payload.message ?? payload.error ?? "Could not queue scan.");
      }
      idempotencyKey.current = null;
      setTarget("");
      setAuthorized(false);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not queue scan.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-w-0 p-4 sm:p-6">
      <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
        <div><h1 className="text-lg font-semibold">Passive scans</h1><p className="text-xs text-gray-500">Authorized DNS, email, RDAP/ASN, TLS/header, archive, and DNS-verified web posture checks. No crawling or exploit payloads.</p></div>
        <span className="rounded-full border border-line px-3 py-1.5 text-xs text-gray-400">Active scanners disabled</span>
      </header>

      <section aria-label="Active scan gate status" className="mb-6 rounded-lg border border-line bg-panel p-4">
        <div className="mb-3 flex items-center gap-2 text-sm font-medium text-gray-300"><LockKeyhole size={15}/>Active scan gate status</div>
        <p className="mb-3 text-xs text-gray-500">Active checks are default-deny and are not available unless every server, project, DNS, scope, SSRF, and runner gate passes. Passive checks remain available independently.</p>
        {gateStatusError ? <p role="status" className="text-xs text-rose-400">{gateStatusError}</p> : !gateStatus ? <p className="text-xs text-gray-500">Checking selected project…</p> : <div className="flex flex-wrap gap-2">
          {!gateStatus.gates.serverEnabled && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">Server Flag disabled</span>}
          {!gateStatus.gates.dnsVerified && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">DNS TXT verification required</span>}
          {gateStatus.gates.dnsVerified && !gateStatus.gates.dnsVerificationFresh && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">DNS verification expired</span>}
          {!gateStatus.gates.projectOptIn && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">Project Opt-In required</span>}
          {!gateStatus.gates.runnerRegistered && <span className="rounded-full border border-amber/30 px-2.5 py-1 text-xs text-amber">No active runner registered</span>}
          {gateStatus.gates.serverEnabled && gateStatus.gates.dnsVerified && gateStatus.gates.dnsVerificationFresh && gateStatus.gates.projectOptIn && gateStatus.gates.runnerRegistered && <span className="rounded-full border border-emerald/30 px-2.5 py-1 text-xs text-emerald">Active scan gates ready</span>}
        </div>}
      </section>

      <form onSubmit={launchScan} className="mb-6 rounded-lg border border-line bg-panel p-5">
        <div className="mb-4 grid gap-4 md:grid-cols-[1fr_1fr_1fr_auto] md:items-end">
          <label className="text-sm text-gray-400">Project
            <select required value={projectId} onChange={(event) => { idempotencyKey.current = null; setProjectId(event.target.value); }} disabled={projects.length === 0} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 text-gray-100">
              {projects.length === 0 && <option value="">Create a project first</option>}
              {projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
            </select>
          </label>
          <label className="text-sm text-gray-400">In-scope domain or IP
            <input required value={target} onChange={(event) => { idempotencyKey.current = null; setTarget(event.target.value); }} maxLength={253} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-gray-100" placeholder="example.com" />
          </label>
          <label className="text-sm text-gray-400">Check
            <select value={type} onChange={(event) => { idempotencyKey.current = null; setType(event.target.value as "DNS" | "TLS_HEADERS" | "WEB_SECURITY"); }} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 text-gray-100">
              <option value="DNS">DNS records · 1 credit</option>
              <option value="TLS_HEADERS">TLS & HTTP headers · 2 credits</option>
              <option value="WEB_SECURITY">Verified web security posture · 3 credits</option>
            </select>
          </label>
          <button type="submit" disabled={submitting || !projectId || !authorized || (type === "WEB_SECURITY" && !dnsTxtReady)} className="flex items-center justify-center gap-2 rounded-md bg-amber px-4 py-2.5 text-sm font-semibold text-amber-contrast hover:bg-amber-hover disabled:cursor-not-allowed disabled:opacity-50">
            {submitting ? <LoaderCircle size={16} className="animate-spin" /> : <Radar size={16} />}
            Queue scan
          </button>
        </div>
        {type === "WEB_SECURITY" && <div className="mb-4 space-y-2"><span className="inline-flex items-center gap-1.5 rounded-full border border-amber/30 px-2.5 py-1 text-[11px] font-medium text-amber"><LockKeyhole size={12}/>DNS Verified Only</span><p role="status" className="rounded-md border border-amber/20 bg-amber/5 px-3 py-2 text-xs text-amber">{dnsTxtReady ? "DNS TXT ownership verification is fresh. This check is limited to DNS records, a TLS handshake, and one HTTPS HEAD request." : "DNS TXT verification is required and must be fresh before this check can be launched."}</p></div>}
        <label className="flex items-start gap-2 text-xs leading-5 text-gray-400">
          <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} className="mt-1 accent-amber" />
          I confirm I am authorized to assess this target and it is included in this project&apos;s allow scope. Checks are read-only and block private or non-public IP destinations.
        </label>
      </form>

      {error && <p role="alert" className="mb-5 rounded-md border border-rose-500/30 bg-panel p-4 text-sm text-rose-400">{error}</p>}

      <section className="min-w-0 overflow-hidden rounded-lg border border-line bg-panel">
        <div className="flex h-12 items-center justify-between border-b border-line px-4 sm:px-5">
          <h2 className="text-sm font-medium">Scan history</h2>
          <button onClick={() => void refresh()} className="text-xs text-gray-400 hover:text-amber">Refresh</button>
        </div>
        {loading ? <div className="p-6 text-sm text-gray-500">Loading scan history…</div> :
          scans.length === 0 ? <div className="grid min-h-56 place-items-center text-center"><div><Activity className="mx-auto text-gray-600" size={28}/><p className="mt-3 text-sm text-gray-400">No scans yet</p><p className="mt-1 text-xs text-gray-600">Create a project, set its scope, then queue a passive check.</p></div></div> :
            <>
            <div className="hidden overflow-x-auto lg:block"><table className="w-full min-w-[640px] text-left text-sm">
              <thead className="text-xs text-gray-500"><tr><th className="px-5 py-3 font-medium">Target</th><th className="px-5 py-3 font-medium">Project</th><th className="px-5 py-3 font-medium">Check</th><th className="px-5 py-3 font-medium">Status</th><th className="px-5 py-3 font-medium">Created</th><th className="px-5 py-3"/></tr></thead>
              <tbody className="divide-y divide-line/70">{scans.map((scan) => <tr key={scan.id}>
                <td className="break-all px-5 py-4 font-mono text-xs text-gray-200">{scan.target}</td>
                <td className="px-5 py-4 text-xs text-gray-400">{scan.project.name}</td>
                <td className="px-5 py-4 text-xs text-gray-400">{getScanLabel(scan.type)}</td>
                <td className={`px-5 py-4 text-xs font-medium ${statusClass[scan.status] ?? "text-gray-400"}`}>{scan.status}</td>
                <td className="px-5 py-4 text-xs text-gray-500">{new Date(scan.createdAt).toLocaleString()}</td>
                <td className="px-5 py-4 text-right"><Link href={`/dashboard/scans/${scan.id}`} aria-label={`View ${scan.target} scan`} className="inline-flex items-center gap-1 text-xs text-amber hover:underline"><ExternalLink size={13}/>Details</Link></td>
              </tr>)}</tbody>
            </table></div>
            <div className="divide-y divide-line/70 lg:hidden">
              {scans.map((scan) => <article key={scan.id} className="space-y-3 p-4">
                <div className="flex items-start justify-between gap-3">
                  <p className="min-w-0 break-all font-mono text-xs text-gray-200">{scan.target}</p>
                  <span className={`shrink-0 text-xs font-medium ${statusClass[scan.status] ?? "text-gray-400"}`}>{scan.status}</span>
                </div>
                <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
                  <div className="min-w-0"><dt className="text-gray-600">Project</dt><dd className="break-words text-gray-400">{scan.project.name}</dd></div>
                  <div><dt className="text-gray-600">Check</dt><dd className="text-gray-400">{getScanLabel(scan.type)}</dd></div>
                  <div className="col-span-2"><dt className="text-gray-600">Created</dt><dd className="text-gray-500">{new Date(scan.createdAt).toLocaleString()}</dd></div>
                </dl>
                <Link href={`/dashboard/scans/${scan.id}`} aria-label={`View ${scan.target} scan`} className="inline-flex items-center gap-1 text-xs text-amber hover:underline"><ExternalLink size={13}/>Details</Link>
              </article>)}
            </div>
            </>
          }
      </section>
      <p className="mt-4 flex items-center gap-2 text-xs text-gray-600"><CircleDollarSign size={14}/>Scan credits are reserved before queueing and refunded after terminal worker failures. Billing and top-ups are disabled.</p>
    </div>
  );
}
