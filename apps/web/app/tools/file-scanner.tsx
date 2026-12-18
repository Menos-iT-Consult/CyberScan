"use client";

import Link from "next/link";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { LoaderCircle, ShieldAlert, ShieldCheck } from "lucide-react";

type Project = { id: string; name: string };
type Health = { malwareScanner?: { enabled?: boolean; ready?: boolean } };

export default function FileScanner() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectId, setProjectId] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [scannerReady, setScannerReady] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [message, setMessage] = useState("");
  const [scanId, setScanId] = useState("");
  const [infected, setInfected] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [projectsResponse, healthResponse] = await Promise.all([
        fetch("/api/v1/projects"),
        fetch("/api/health"),
      ]);
      const projectsPayload = await projectsResponse.json();
      const healthPayload = await healthResponse.json() as Health;
      if (!projectsResponse.ok) throw new Error(projectsPayload.message ?? "Could not load projects.");
      const nextProjects = projectsPayload.data as Project[];
      setProjects(nextProjects);
      setProjectId((current) => current || nextProjects[0]?.id || "");
      setScannerReady(healthResponse.ok && healthPayload.malwareScanner?.enabled === true && healthPayload.malwareScanner.ready === true);
    } catch (reason) {
      setScannerReady(false);
      setMessage(reason instanceof Error ? reason.message : "Could not check upload scanning readiness.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void loadData(); }, [loadData]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file || !projectId || !authorized) return;
    setSubmitting(true);
    setMessage("");
    setScanId("");
    setInfected(false);
    try {
      const response = await fetch("/api/v1/scans/upload", {
        method: "POST",
        headers: {
          "Content-Type": "application/octet-stream",
          "X-Project-Id": projectId,
          "Idempotency-Key": crypto.randomUUID(),
          "X-Authorization-Confirmed": "true",
          "X-Authorization-Accepted-At": new Date().toISOString(),
          "X-File-Name": file.name.replace(/[^\x20-\x7e]/g, "_").slice(0, 255),
        },
        body: file,
      });
      const payload = await response.json();
      if (payload.jobId) setScanId(payload.jobId as string);
      if (response.status === 422 && payload.error === "MALWARE_DETECTED") {
        setInfected(true);
        setMessage("Malware was detected. The temporary upload was deleted and the file was not retained.");
        return;
      }
      if (!response.ok) throw new Error(payload.message ?? payload.error ?? "Could not scan this file.");
      setMessage("No known malware signature was detected. The temporary upload was deleted.");
      setFile(null);
      setAuthorized(false);
    } catch (reason) {
      setMessage(reason instanceof Error ? reason.message : "Could not scan this file.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section aria-labelledby="file-scanner-title" className="mt-6 rounded-lg border border-line bg-panel p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck size={17} className="text-gray-400" />
            <h2 id="file-scanner-title" className="text-sm font-medium">ClamAV file scanner</h2>
          </div>
          <p className="mt-1 text-xs text-gray-500">Files are streamed to temporary storage, scanned before use, and deleted afterward. Maximum size: 4 MiB.</p>
        </div>
        <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs ${scannerReady ? "border-emerald/30 text-emerald" : "border-amber/30 text-amber"}`}>
          {scannerReady ? <ShieldCheck size={13} /> : <ShieldAlert size={13} />}
          {loading ? "Checking ClamAV…" : scannerReady ? "Upload scanning ready" : "ClamAV unavailable"}
        </span>
      </div>
      <form onSubmit={submit} className="grid gap-4 md:grid-cols-2">
        <label className="text-xs text-gray-400">Project
          <select required value={projectId} disabled={loading || projects.length === 0} onChange={(event) => setProjectId(event.target.value)} className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 text-sm text-gray-100">
            {projects.length === 0 && <option value="">{loading ? "Loading projects…" : "Create a project first"}</option>}
            {projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
          </select>
        </label>
        <label className="text-xs text-gray-400">File to scan
          <input required type="file" onChange={(event) => setFile(event.target.files?.[0] ?? null)} className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2 text-sm text-gray-300 file:mr-3 file:rounded file:border-0 file:bg-muted file:px-3 file:py-1.5 file:text-xs file:text-gray-200" />
        </label>
        {file && file.size > 4 * 1024 * 1024 && <p role="alert" className="text-xs text-rose-400 md:col-span-2">File exceeds the 4 MiB upload limit.</p>}
        <label className="flex items-start gap-2 text-xs leading-5 text-gray-400 md:col-span-2">
          <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} className="mt-1 accent-amber" />
          I am authorized to upload this file and understand that it will be temporarily stored for malware screening.
        </label>
        {message && <div role={infected ? "alert" : "status"} className={`rounded-md border p-3 text-xs md:col-span-2 ${infected ? "border-rose-500/30 text-rose-400" : "border-line text-gray-300"}`}>
          {message}
          {scanId && <Link href={`/dashboard/scans/${scanId}`} className="ml-2 text-amber hover:underline">View report</Link>}
        </div>}
        <button type="submit" disabled={submitting || !scannerReady || !projectId || !file || file.size > 4 * 1024 * 1024 || !authorized} className="inline-flex w-fit items-center gap-2 rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover disabled:cursor-not-allowed disabled:opacity-50 md:col-span-2">
          {submitting && <LoaderCircle size={15} className="animate-spin" />}
          {submitting ? "Scanning…" : "Scan file · 1 credit"}
        </button>
      </form>
    </section>
  );
}
