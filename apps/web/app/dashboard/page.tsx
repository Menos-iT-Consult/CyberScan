"use client";

import { useEffect, useState } from "react";
import { Activity, CircleDollarSign, FolderCheck, Radar, ShieldAlert, Terminal } from "lucide-react";

const API = "/api";
type ProjectSummary = { id: string; name: string; verifiedAt: string | null };

export default function DashboardPage() {
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [apiError, setApiError] = useState("");

  async function refresh() {
    try {
      const response = await fetch(`${API}/v1/projects`);
      if (!response.ok) throw new Error(response.status === 401 ? "Your session expired. Sign in again." : "Could not load projects.");
      const projectData = await response.json();
      setProjects(projectData.data);
      setApiError("");
    } catch (error) {
      setApiError(error instanceof Error ? error.message : "Could not load account data.");
    }
  }

  useEffect(() => { void refresh(); }, []);

  return (
    <div className="min-h-screen">
      <header className="flex h-16 items-center justify-between border-b border-line px-6"><div><h1 className="text-lg font-semibold">Overview</h1><p className="text-xs text-gray-500">Your account and authorized projects</p></div><a href="/projects" className="flex items-center gap-2 rounded-md bg-amber px-4 py-2 text-sm font-semibold text-amber-contrast hover:bg-amber-hover"><Radar size={16}/>Manage projects</a></header>
      <div className="p-6">
        {apiError && <p role="status" className="mb-5 rounded-md border border-line bg-panel p-4 text-sm text-gray-400">{apiError}</p>}
        <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[
            ["Credits remaining", "Not available", CircleDollarSign, "text-gray-400"],
            ["Active scans", "Not available", Activity, "text-amber"],
            ["Verified projects", projects.filter((project) => project.verifiedAt).length, FolderCheck, "text-emerald"],
            ["Open findings", "Not available", ShieldAlert, "text-amber-400"],
          ].map(([label,value,Icon,color])=>{ const I=Icon as typeof Activity; return <article key={String(label)} className="rounded-lg border border-line bg-panel p-5"><div className="flex justify-between"><span className="text-sm text-gray-400">{label as string}</span><I size={17} className={color as string}/></div><div className="mt-3 text-2xl font-semibold">{value as number|string}</div></article>; })}
        </div>
        <article className="overflow-hidden rounded-lg border border-line bg-panel">
          <div className="flex h-12 items-center justify-between border-b border-line px-5"><h2 className="text-sm font-medium">Your projects</h2><a href="/projects" className="text-xs text-amber hover:underline">View all</a></div>
          {projects.length === 0 ? <div className="grid min-h-56 place-items-center text-center"><div><Terminal className="mx-auto text-gray-600" size={28}/><p className="mt-3 text-sm text-gray-400">No projects yet</p><p className="mt-1 text-xs text-gray-600">Create a project and define its authorized scope.</p></div></div> :
            <ul className="divide-y divide-line/70">{projects.map((project)=><li key={project.id} className="flex items-center justify-between px-5 py-4"><a href="/projects" className="text-sm hover:text-amber">{project.name}</a><span className="text-xs text-gray-500">{project.verifiedAt ? "DNS verified" : "Not verified"}</span></li>)}</ul>}
        </article>
      </div>
    </div>
  );
}
