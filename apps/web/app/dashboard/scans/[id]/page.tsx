"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { ArrowDownToLine, ArrowLeft, Check, CircleAlert, Copy, LoaderCircle, Radio } from "lucide-react";
import { buildRemediationPrompt } from "../remediation-prompt";

type LogEntry = {
  id: string;
  sequence: number;
  timestamp: string;
  level: string;
  stage: string;
  message: string;
  metadata?: unknown;
};
type Finding = {
  tool: string;
  location?: string | null;
  title: string;
  severity: string;
  description: string;
  remediation: string;
  evidence?: Record<string, unknown> | null;
};
type Scan = {
  id: string;
  target: string;
  type: string;
  status: string;
  error?: string | null;
  createdAt: string;
  startedAt?: string | null;
  completedAt?: string | null;
  project: { name: string };
};
type Report = {
  executiveSummary: string;
  assetBreakdown: Record<string, unknown>;
  findings: Finding[];
  suggestions: unknown;
  generatedAt: string;
};

const terminalStatuses = new Set(["SUCCEEDED", "FAILED", "CANCELLED"]);

function getScanLabel(type: string) {
  switch (type) {
    case "DNS": return "DNS · 1 credit";
    case "TLS_HEADERS": return "TLS & headers · 2 credits";
    case "WEB_SECURITY": return "Verified web security · 3 credits";
    case "EMAIL_SECURITY": return "Email security · 1 credit";
    case "RDAP_ASN": return "RDAP / ASN · 1 credit";
    case "ARCHIVE_URLS": return "Archive URLs · 2 credits";
    default: return type;
  }
}

function logColor(level: string) {
  if (level === "error") return "text-rose-400";
  if (level === "warn") return "text-amber";
  return "text-gray-300";
}

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const scanId = params?.id ?? "";
  const [scan, setScan] = useState<Scan | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [promptCopied, setPromptCopied] = useState(false);
  const [promptCopyError, setPromptCopyError] = useState("");

  const refreshScan = useCallback(async () => {
    const response = await fetch(`/api/v1/scans/${scanId}`);
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.message ?? payload.error ?? "Could not load scan.");
    setScan(payload as Scan);
    if (payload.status === "SUCCEEDED") {
      const reportResponse = await fetch(`/api/v1/scans/${scanId}/report`);
      if (reportResponse.ok) setReport(await reportResponse.json() as Report);
    }
  }, [scanId]);

  useEffect(() => {
    if (!scanId) {
      setLoading(false);
      setError("Scan ID is missing.");
      return;
    }
    let active = true;
    let source: EventSource | undefined;
    const bySequence = new Map<number, LogEntry>();

    async function start() {
      try {
        const [scanResponse, logsResponse] = await Promise.all([
          fetch(`/api/v1/scans/${scanId}`),
          fetch(`/api/v1/scans/${scanId}/logs`),
        ]);
        const scanPayload = await scanResponse.json();
        const logsPayload = await logsResponse.json();
        if (!scanResponse.ok || !logsResponse.ok) {
          throw new Error(scanPayload.message ?? logsPayload.message ?? "Could not load scan details.");
        }
        if (!active) return;
        setScan(scanPayload as Scan);
        for (const entry of logsPayload.data as LogEntry[]) bySequence.set(entry.sequence, entry);
        setLogs([...bySequence.values()].sort((a, b) => a.sequence - b.sequence));
        if (scanPayload.status === "SUCCEEDED") {
          const reportResponse = await fetch(`/api/v1/scans/${scanId}/report`);
          if (reportResponse.ok && active) setReport(await reportResponse.json() as Report);
        }
        if (!terminalStatuses.has(scanPayload.status)) {
          source = new EventSource(`/api/v1/scans/${scanId}/stream`);
          source.addEventListener("log", (event) => {
            const entry = JSON.parse((event as MessageEvent<string>).data) as LogEntry;
            bySequence.set(entry.sequence, entry);
            if (active) setLogs([...bySequence.values()].sort((a, b) => a.sequence - b.sequence));
          });
          source.addEventListener("complete", () => {
            source?.close();
            void refreshScan().catch((reason) => {
              if (active) setError(reason instanceof Error ? reason.message : "Could not refresh completed scan.");
            });
          });
        }
        setError("");
      } catch (reason) {
        if (active) setError(reason instanceof Error ? reason.message : "Could not load scan details.");
      } finally {
        if (active) setLoading(false);
      }
    }

    void start();
    const poll = window.setInterval(() => {
      void refreshScan().catch((reason) => {
        if (active) setError(reason instanceof Error ? reason.message : "Could not refresh scan status.");
      });
    }, 5000);
    return () => {
      active = false;
      source?.close();
      window.clearInterval(poll);
    };
  }, [scanId, refreshScan]);

  const suggestions = Array.isArray(report?.suggestions)
    ? report.suggestions.filter((suggestion): suggestion is string => typeof suggestion === "string")
    : [];

  async function copyRemediationPrompt() {
    if (!scan || !report || report.findings.length === 0) return;
    try {
      await navigator.clipboard.writeText(buildRemediationPrompt(scan.target, report.findings));
      setPromptCopied(true);
      setPromptCopyError("");
      window.setTimeout(() => setPromptCopied(false), 2000);
    } catch {
      setPromptCopyError("Clipboard access failed. Check browser permissions and try again.");
    }
  }

  return (
    <div className="min-w-0 p-4 sm:p-6">
      <Link href="/dashboard/scans" className="mb-5 inline-flex items-center gap-2 text-xs text-gray-400 hover:text-amber"><ArrowLeft size={14}/>Scan history</Link>
      {loading ? <div className="grid min-h-64 place-items-center text-sm text-gray-500"><LoaderCircle className="mr-2 inline animate-spin" size={16}/>Loading scan…</div> :
        error && !scan ? <div role="alert" className="rounded-lg border border-rose-500/30 bg-panel p-5 text-sm text-rose-400">{error}</div> :
          scan && <>
            <header className="mb-6 flex flex-wrap items-start justify-between gap-4">
              <div><h1 className="font-mono text-lg font-semibold">{scan.target}</h1><p className="mt-1 text-xs text-gray-500">{scan.project.name} · {getScanLabel(scan.type)} · {new Date(scan.createdAt).toLocaleString()}</p></div>
              <span className={`rounded-full border border-line px-3 py-1.5 text-xs ${scan.status === "SUCCEEDED" ? "text-emerald" : scan.status === "FAILED" ? "text-rose-400" : "text-amber"}`}>{scan.status}</span>
            </header>
            {scan.status === "QUEUED" && <p role="status" className="mb-4 rounded-md border border-line bg-panel p-3 text-xs text-gray-400">Scans run asynchronously. If this remains queued without new log entries, check the API health endpoint for scan-worker readiness.</p>}
            {error && <p role="status" className="mb-4 rounded-md border border-line bg-panel p-3 text-xs text-amber">{error}</p>}

            {scan.error && <div className="mb-5 flex items-start gap-2 rounded-md border border-rose-500/30 bg-panel p-4 text-sm text-rose-400"><CircleAlert size={16} className="mt-0.5 shrink-0"/><p>{scan.error} Credits are refunded for terminal worker failures.</p></div>}

            <section className="mb-6 overflow-hidden rounded-lg border border-line bg-panel">
              <div className="flex items-center justify-between border-b border-line px-5 py-3"><h2 className="flex items-center gap-2 text-sm font-medium"><Radio size={15} className={terminalStatuses.has(scan.status) ? "text-gray-500" : "text-amber"}/>Live log timeline</h2><span className="text-xs text-gray-500">{logs.length} entries</span></div>
              <div aria-live="polite" className="max-h-[28rem] min-h-40 space-y-2 overflow-y-auto p-4 font-mono text-xs">
                {logs.length === 0 ? <p className="text-gray-500">Waiting for the worker…</p> : logs.map((entry) => <div key={entry.sequence} className="grid gap-1 sm:grid-cols-[170px_52px_90px_1fr]">
                  <time className="text-gray-600">{new Date(entry.timestamp).toLocaleTimeString()}</time><span className={logColor(entry.level)}>{entry.level.toUpperCase()}</span><span className="text-amber/80">{entry.stage}</span><span className="break-words text-gray-300">{entry.message}{entry.metadata ? <span className="ml-2 text-gray-600">{JSON.stringify(entry.metadata)}</span> : null}</span>
                </div>)}
              </div>
            </section>

            {report && <section className="rounded-lg border border-line bg-panel">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-3"><div><h2 className="text-sm font-medium">Scan report</h2><p className="mt-1 text-xs text-gray-500">Generated {new Date(report.generatedAt).toLocaleString()}</p></div><div className="flex flex-wrap gap-2"><button type="button" onClick={() => void copyRemediationPrompt()} disabled={report.findings.length === 0} className="inline-flex items-center gap-2 rounded-md border border-line px-3 py-2 text-xs text-gray-300 hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50">{promptCopied ? <Check size={14}/> : <Copy size={14}/>} {promptCopied ? "Copied fix prompt" : "Copy fix prompt"}</button><a href={`/api/v1/scans/${scanId}/report?format=json`} className="inline-flex items-center gap-2 rounded-md border border-line px-3 py-2 text-xs text-gray-300 hover:bg-muted"><ArrowDownToLine size={14}/>Export JSON</a><a href={`/api/v1/scans/${scanId}/report?format=markdown`} className="inline-flex items-center gap-2 rounded-md border border-line px-3 py-2 text-xs text-gray-300 hover:bg-muted"><ArrowDownToLine size={14}/>Export Markdown</a></div></div>
              {promptCopyError && <p role="status" className="border-b border-line px-5 py-2 text-xs text-rose-400">{promptCopyError}</p>}
              <div className="space-y-6 p-5">
                <div><h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">Executive summary</h3><p className="mt-2 text-sm leading-6 text-gray-300">{report.executiveSummary}</p></div>
                <div><h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">Findings</h3>{report.findings.length === 0 ? <p className="mt-2 text-sm text-emerald">No findings were generated.</p> : <div className="mt-3 space-y-3">{report.findings.map((finding) => <article key={`${finding.title}-${finding.severity}`} className="rounded-md border border-line p-4"><div className="flex items-center justify-between gap-3"><h4 className="text-sm font-medium">{finding.title}</h4><span className="text-xs uppercase text-amber">{finding.severity}</span></div><p className="mt-1 text-xs text-gray-500">{finding.tool}{finding.location ? ` · ${finding.location}` : ""}</p><p className="mt-2 text-sm text-gray-400">{finding.description}</p><p className="mt-2 text-xs leading-5 text-gray-500"><strong className="text-gray-400">Remediation:</strong> {finding.remediation}</p>{finding.evidence && <pre className="mt-2 overflow-auto text-xs text-gray-500">{JSON.stringify(finding.evidence, null, 2)}</pre>}</article>)}</div>}</div>
                <details className="rounded-md border border-line p-4"><summary className="cursor-pointer text-xs font-semibold uppercase tracking-wide text-gray-500">Tool results</summary><pre className="mt-3 max-h-[32rem] overflow-auto whitespace-pre-wrap break-words text-xs leading-5 text-gray-400">{JSON.stringify(report.assetBreakdown, null, 2)}</pre></details>
                <div><h3 className="text-xs font-semibold uppercase tracking-wide text-gray-500">Suggestions</h3><ul className="mt-2 list-inside list-disc space-y-1 text-sm text-gray-400">{suggestions.map((suggestion) => <li key={suggestion}>{suggestion}</li>)}</ul></div>
              </div>
            </section>}
          </>}
    </div>
  );
}
