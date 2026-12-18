"use client";

import { useState } from "react";
import { ScanSearch } from "lucide-react";
import { analyzeSecurityHeaders } from "./utility-logic";

export default function HeaderAnalyzer() {
  const [input, setInput] = useState("");
  const [result, setResult] = useState<ReturnType<typeof analyzeSecurityHeaders> | null>(null);
  const [error, setError] = useState("");

  function analyze() {
    setError("");
    setResult(null);
    try {
      setResult(analyzeSecurityHeaders(input));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not analyze these headers.");
    }
  }

  return (
    <div>
      <div className="mb-3 flex items-center gap-2"><ScanSearch size={17} className="text-gray-400"/><h2 className="text-sm font-medium">HTTP security-header analyzer</h2></div>
      <p className="mb-4 text-xs text-gray-400">Paste response headers to review common browser protections and cookie flags. Analysis runs locally; it does not fetch a URL.</p>
      <label htmlFor="header-input" className="mb-2 block text-xs text-gray-400">HTTP response headers</label>
      <textarea id="header-input" value={input} onChange={(event) => { setInput(event.target.value); setResult(null); setError(""); }} maxLength={50000} rows={6} spellCheck={false} className="w-full resize-y rounded-md border border-line bg-ink p-3 font-mono text-xs leading-6 outline-none focus:border-amber" placeholder={"HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000; includeSubDomains\nContent-Security-Policy: default-src 'self'"} />
      <button type="button" onClick={analyze} className="mt-4 rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Analyze locally</button>
      {error && <p role="alert" className="mt-4 rounded-md border border-rose-400/30 p-3 text-sm text-rose-400">{error}</p>}
      {result && <div className="mt-5 space-y-3">
        <h3 className="text-xs font-medium text-gray-400">ASSESSMENTS ({result.assessments.length})</h3>
        {result.assessments.map((assessment) => <article key={assessment.name} className="rounded-md border border-line bg-ink p-3">
          <div className="flex flex-wrap items-center justify-between gap-2"><h4 className="text-sm font-medium">{assessment.name}</h4><span className={`text-xs uppercase ${assessment.status === "missing" ? "text-amber" : assessment.status === "review" ? "text-amber" : "text-emerald"}`}>{assessment.status}</span></div>
          <p className="mt-1 text-xs leading-5 text-gray-400">{assessment.detail}</p><p className="mt-1 text-xs leading-5 text-gray-500">{assessment.remediation}</p>
        </article>)}
      </div>}
    </div>
  );
}
