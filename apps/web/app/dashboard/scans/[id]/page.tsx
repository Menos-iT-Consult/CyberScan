"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";

const API = process.env.NODE_ENV === "development" ? process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:4000" : "";
type Log = { timestamp: string; level: string; stage: string; message: string };

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const id = params?.id ?? "";
  const [logs, setLogs] = useState<Log[]>([]);
  const [tab, setTab] = useState("Terminal");
  const [streamError, setStreamError] = useState("");

  useEffect(() => {
    if (!id) {
      setStreamError("Scan ID is unavailable.");
      return;
    }
    if (!API) {
      setStreamError("Scan operations are disabled until authentication and durable storage are implemented.");
      return;
    }
    const source = new EventSource(`${API}/v1/scans/${id}/stream`);
    source.addEventListener("log", (event) => setLogs((current) => [...current, JSON.parse((event as MessageEvent).data) as Log]));
    source.onerror = () => setStreamError("The live scan stream is unavailable.");
    return () => source.close();
  }, [id]);

  return (
    <div className="p-6">
      <header className="mb-6 flex items-end justify-between"><div><h1 className="font-mono text-lg">Scan {String(id).slice(0,8)}</h1><p className="mt-1 text-xs text-gray-500">Live execution console</p></div><span className="rounded-full bg-amber/10 px-3 py-1 text-xs text-amber-400">Live</span></header>
      {streamError && <p role="status" className="mb-5 rounded-md border border-line bg-panel p-4 text-sm text-gray-400">{streamError}</p>}
      <div className="grid gap-5 xl:grid-cols-[1fr_380px]">
      <section className="overflow-hidden rounded-lg border border-line bg-ink">
        <div className="flex border-b border-line">{["Terminal","Results","Report","Raw JSON"].map((name)=><button key={name} onClick={()=>setTab(name)} className={`px-4 py-3 text-xs ${tab===name?"border-b border-amber text-amber":"text-gray-500"}`}>{name}</button>)}</div>
        {tab==="Terminal" ? <div className="h-[520px] overflow-auto p-4 font-mono text-xs leading-7">{logs.map((log,i)=><div key={i}><span className="text-gray-600">{new Date(log.timestamp).toLocaleTimeString()}</span> <span className={log.level==="error"?"text-rose-400":log.level==="warn"?"text-amber-400":"text-gray-400"}>[{log.level}]</span> <span className="text-amber">{log.stage}</span> {log.message}</div>)}{logs.length===0&&<div className="text-gray-600">Waiting for persisted stream history…</div>}</div> : <div className="grid h-[520px] place-items-center text-sm text-gray-500">{tab} view will populate when the report completes.</div>}
        </section>
        <aside className="space-y-4"><div className="rounded-lg border border-line bg-panel p-5"><h2 className="text-sm">Stage progress</h2>{["Scope validation","DNS resolution","Security headers","Report generation"].map((name,i)=><div key={name} className="mt-4 flex items-center gap-3 text-xs text-gray-400"><span className={`grid size-5 place-items-center rounded-full ${i<logs.length?"bg-emerald text-ink":"bg-line"}`}>{i<logs.length?"✓":i+1}</span>{name}</div>)}</div></aside>
      </div>
    </div>
  );
}
