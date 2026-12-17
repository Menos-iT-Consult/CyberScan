"use client";

import { useEffect, useState } from "react";
import { Activity, CircleDollarSign, FolderCheck, Radar, Search, ShieldAlert, Terminal } from "lucide-react";

const API = process.env.NEXT_PUBLIC_API_URL ?? (process.env.NODE_ENV === "development" ? "http://localhost:4000" : "");
const API_UNAVAILABLE = "The API is internal and not connected to this web-only deployment. Scan actions remain disabled until authenticated API routing is configured.";
type Scan = { id: string; target: string; type: string; status: string; createdAt: string };
type ProjectSummary = { verifiedAt: string | null };

export default function DashboardPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [balance, setBalance] = useState<number | null>(null);
  const [verifiedAssets, setVerifiedAssets] = useState<number | null>(null);
  const [openFindings, setOpenFindings] = useState<number | null>(null);
  const [target, setTarget] = useState("");
  const [loading, setLoading] = useState(false);
  const [apiError, setApiError] = useState("");

  async function refresh() {
    if (!API) {
      setApiError(API_UNAVAILABLE);
      return;
    }
    try {
      const responses = await Promise.all([
        fetch(`${API}/v1/scans`),
        fetch(`${API}/v1/credits/balance`),
        fetch(`${API}/v1/projects`),
        fetch(`${API}/v1/findings`),
      ]);
      if (responses.some((response) => !response.ok)) throw new Error("The API returned an unsuccessful response.");
      const [scanData, creditData, projectData, findingData] = await Promise.all(responses.map((response) => response.json()));
      setScans(scanData.data);
      setBalance(creditData.balance);
      setVerifiedAssets((projectData.data as ProjectSummary[]).filter((project) => project.verifiedAt).length);
      setOpenFindings(findingData.data.length);
      setApiError("");
    } catch (error) {
      setApiError(error instanceof Error ? error.message : "Could not load API data.");
    }
  }

  useEffect(() => { void refresh(); }, []);

  async function launchDemo() {
    if (!API) {
      setApiError(API_UNAVAILABLE);
      return;
    }
    setLoading(true);
    try {
      const projectsResponse = await fetch(`${API}/v1/projects`);
      if (!projectsResponse.ok) throw new Error("Could not load projects from the API.");
      let projectId: string | undefined = (await projectsResponse.json()).data?.[0]?.id;
      if (!projectId) {
        const created = await fetch(`${API}/v1/projects`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "Local Research", scopes: [{ type: "ALLOW_DOMAIN", value: "*.example.com", enabled: true }, { type: "ALLOW_DOMAIN", value: "example.com", enabled: true }] }) });
        if (!created.ok) throw new Error("Could not create a project.");
        projectId = (await created.json()).id;
      }
      if (!projectId) throw new Error("The API did not return a project identifier.");
      const scanTarget = target || "example.com";
      const response = await fetch(`${API}/v1/scans`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ projectId, target: scanTarget, type: "DNS", authorization: { authorized: true, acceptedTermsAt: new Date().toISOString() } }) });
      if (!response.ok) throw new Error("The API rejected the scan request.");
      setApiError("");
      await refresh();
    } catch (error) {
      setApiError(error instanceof Error ? error.message : "Could not launch the scan.");
    } finally { setLoading(false); }
  }

  return (
    <div className="min-h-screen">
      <header className="flex h-16 items-center justify-between border-b border-line px-6"><div><h1 className="text-lg font-semibold">Overview</h1><p className="text-xs text-gray-500">Authorized workspace activity</p></div><button onClick={launchDemo} disabled={loading || !API} className="flex items-center gap-2 rounded-md bg-amber px-4 py-2 text-sm font-semibold text-amber-contrast hover:bg-amber-hover disabled:opacity-50"><Radar size={16}/>{loading?"Launching…":API?"New scan":"API unavailable"}</button></header>
      <div className="p-6">
        {apiError && <p role="status" className="mb-5 rounded-md border border-line bg-panel p-4 text-sm text-gray-400">{apiError}</p>}
        <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[
            ["Credits remaining", balance ?? "—", CircleDollarSign, "text-gray-400"],
            ["Active scans", API ? scans.filter((s)=>s.status==="QUEUED"||s.status==="RUNNING").length : "—", Activity, "text-amber"],
            ["Verified assets", verifiedAssets ?? "—", FolderCheck, "text-emerald"],
            ["Open findings", openFindings ?? "—", ShieldAlert, "text-amber-400"],
          ].map(([label,value,Icon,color])=>{ const I=Icon as typeof Activity; return <article key={String(label)} className="rounded-lg border border-line bg-panel p-5"><div className="flex justify-between"><span className="text-sm text-gray-400">{label as string}</span><I size={17} className={color as string}/></div><div className="mt-3 text-2xl font-semibold">{value as number|string}</div></article>; })}
        </div>
        <div className="mb-6 flex rounded-lg border border-line bg-panel p-2"><Search size={16} className="ml-2 mt-2.5 text-gray-500"/><input value={target} onChange={(e)=>setTarget(e.target.value)} placeholder="Target domain (must be in project scope)" className="flex-1 bg-transparent px-3 text-sm outline-none"/></div>
        <article className="overflow-hidden rounded-lg border border-line bg-panel">
          <div className="flex h-12 items-center justify-between border-b border-line px-5"><h2 className="text-sm font-medium">Recent scans</h2><a href="/dashboard/scans" className="text-xs text-amber hover:underline">View all</a></div>
          {scans.length === 0 ? <div className="grid min-h-56 place-items-center text-center"><div><Terminal className="mx-auto text-gray-600" size={28}/><p className="mt-3 text-sm text-gray-400">{API ? "No scans yet" : "Scan history unavailable"}</p><p className="mt-1 text-xs text-gray-600">{API ? "Launch a passive scan to inspect the timeline." : "Connect an authenticated API to load scan history."}</p></div></div> :
            <div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-xs text-gray-500"><tr><th className="px-5 py-3">Target</th><th>Type</th><th>Status</th><th>Created</th></tr></thead><tbody>{scans.map((scan)=><tr key={scan.id} className="border-t border-line/70"><td className="px-5 py-4 font-mono text-xs"><a className="hover:text-amber" href={`/dashboard/scans/${scan.id}`}>{scan.target}</a></td><td className="text-xs text-gray-400">{scan.type}</td><td><span className={`rounded-full px-2 py-1 text-xs ${scan.status==="SUCCEEDED"?"bg-emerald/10 text-emerald":scan.status==="FAILED"?"bg-rose-500/10 text-rose-400":"bg-amber/10 text-amber-400"}`}>{scan.status}</span></td><td className="text-xs text-gray-500">{new Date(scan.createdAt).toLocaleString()}</td></tr>)}</tbody></table></div>}
        </article>
      </div>
    </div>
  );
}
