"use client";

import { useCallback, useEffect, useState } from "react";
import { Activity, CircleDollarSign, FolderCheck, Radar, ShieldAlert, Terminal } from "lucide-react";

const API = "/api";
type ProjectSummary = { id: string; name: string; verifiedAt: string | null };
type ScanSummary = { id: string; target: string; type: string; status: string; createdAt: string };

function getScanLabel(type: string) {
  switch (type) {
    case "DNS": return "DNS";
    case "TLS_HEADERS": return "TLS & headers";
    case "WEB_SECURITY": return "Verified web security";
    case "EMAIL_SECURITY": return "Email security";
    case "RDAP_ASN": return "RDAP / ASN";
    case "ARCHIVE_URLS": return "Archive URLs";
    default: return type;
  }
}

export default function DashboardPage() {
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [credits, setCredits] = useState<number | null>(null);
  const [findings, setFindings] = useState<number | null>(null);
  const [apiError, setApiError] = useState("");

  const refresh = useCallback(async () => {
    try {
      const responses = await Promise.all([
        fetch(`${API}/v1/projects`),
        fetch(`${API}/v1/scans`),
        fetch(`${API}/v1/credits/balance`),
        fetch(`${API}/v1/findings`),
      ]);
      if (responses.some((response) => !response.ok)) {
        if (responses.some((response) => response.status === 401)) throw new Error("Your session expired. Sign in again.");
        throw new Error("Could not load dashboard data.");
      }
      const [projectData, scanData, creditData, findingData] = await Promise.all(responses.map((response) => response.json()));
      setProjects(projectData.data);
      setScans(scanData.data);
      setCredits(creditData.balance);
      setFindings(findingData.total);
      setApiError("");
    } catch (error) {
      setApiError(error instanceof Error ? error.message : "Could not load dashboard data.");
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  const activeScans = scans.filter((scan) => scan.status === "QUEUED" || scan.status === "RUNNING").length;
  const recentScans = scans.slice(0, 5);

  return (
    <div className="min-h-screen">
      <header className="flex min-h-16 flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3 sm:px-6"><div><h1 className="text-lg font-semibold">Overview</h1><p className="text-xs text-gray-500">Your account and authorized projects</p></div><a href="/projects" className="flex shrink-0 items-center gap-2 rounded-md bg-amber px-3 py-2 text-sm font-semibold text-amber-contrast hover:bg-amber-hover sm:px-4"><Radar size={16}/>Manage projects</a></header>
      <div className="min-w-0 p-4 sm:p-6">
        {apiError && <p role="status" className="mb-5 rounded-md border border-line bg-panel p-4 text-sm text-gray-400">{apiError}</p>}
        <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[
            ["Credits remaining", credits ?? "—", CircleDollarSign, "text-gray-400"],
            ["Active scans", activeScans, Activity, "text-amber"],
            ["Verified projects", projects.filter((project) => project.verifiedAt).length, FolderCheck, "text-emerald"],
            ["Findings", findings ?? "—", ShieldAlert, "text-amber-400"],
          ].map(([label,value,Icon,color])=>{ const I=Icon as typeof Activity; return <article key={String(label)} className="rounded-lg border border-line bg-panel p-5"><div className="flex justify-between"><span className="text-sm text-gray-400">{label as string}</span><I size={17} className={color as string}/></div><div className="mt-3 text-2xl font-semibold">{value as number|string}</div></article>; })}
        </div>
        <article className="overflow-hidden rounded-lg border border-line bg-panel">
          <div className="flex h-12 items-center justify-between border-b border-line px-4 sm:px-5"><h2 className="text-sm font-medium">Your projects</h2><a href="/projects" className="text-xs text-amber hover:underline">View all</a></div>
          {projects.length === 0 ? <div className="grid min-h-56 place-items-center text-center"><div><Terminal className="mx-auto text-gray-600" size={28}/><p className="mt-3 text-sm text-gray-400">No projects yet</p><p className="mt-1 text-xs text-gray-600">Create a project and define its authorized scope.</p></div></div> :
            <ul className="divide-y divide-line/70">{projects.map((project)=><li key={project.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-4 sm:px-5"><a href="/projects" className="min-w-0 break-words text-sm hover:text-amber">{project.name}</a><span className="text-xs text-gray-500">{project.verifiedAt ? "DNS verified" : "Not verified"}</span></li>)}</ul>}
        </article>
        <article className="mt-6 overflow-hidden rounded-lg border border-line bg-panel">
          <div className="flex h-12 items-center justify-between border-b border-line px-4 sm:px-5"><h2 className="text-sm font-medium">Recent scans</h2><a href="/dashboard/scans" className="text-xs text-amber hover:underline">View all</a></div>
          {recentScans.length === 0 ? <div className="grid min-h-32 place-items-center text-sm text-gray-500">No scans have been run.</div> :
            <ul className="divide-y divide-line/70">{recentScans.map((scan)=><li key={scan.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-5"><div className="min-w-0"><a href={`/dashboard/scans/${scan.id}`} className="break-all font-mono text-xs hover:text-amber">{scan.target}</a><p className="mt-1 break-words text-xs text-gray-600">{getScanLabel(scan.type)} · {new Date(scan.createdAt).toLocaleString()}</p></div><span className={`shrink-0 text-xs ${scan.status === "SUCCEEDED" ? "text-emerald" : scan.status === "FAILED" ? "text-rose-400" : "text-amber"}`}>{scan.status}</span></li>)}</ul>}
        </article>
      </div>
    </div>
  );
}
