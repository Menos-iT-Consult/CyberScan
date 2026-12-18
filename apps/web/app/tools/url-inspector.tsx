"use client";

import { useState } from "react";
import { Link2 } from "lucide-react";
import { inspectUrl, type UrlInspection } from "./utility-logic";

export default function UrlInspector() {
  const [input, setInput] = useState("");
  const [result, setResult] = useState<UrlInspection | null>(null);
  const [error, setError] = useState("");

  function inspect() {
    setResult(null);
    setError("");
    try {
      setResult(inspectUrl(input));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not inspect this URL.");
    }
  }

  return (
    <div>
      <div className="mb-3 flex items-center gap-2"><Link2 size={17} className="text-gray-400"/><h2 className="text-sm font-medium">URL & query inspector</h2></div>
      <p className="mb-4 text-xs text-gray-400">Parse an absolute HTTP(S) URL locally. This tool never opens or requests the URL.</p>
      <label htmlFor="url-inspector-input" className="mb-2 block text-xs text-gray-400">URL</label>
      <input id="url-inspector-input" type="text" inputMode="url" autoComplete="off" spellCheck={false} value={input} onChange={(event) => { setInput(event.target.value); setResult(null); setError(""); }} maxLength={4000} className="w-full rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-xs outline-none focus:border-amber" placeholder="https://example.com/path?key=value"/>
      <button type="button" onClick={inspect} className="mt-4 rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Inspect locally</button>
      {error && <p role="alert" className="mt-4 rounded-md border border-rose-400/30 p-3 text-sm text-rose-400">{error}</p>}
      {result && <div className="mt-5 space-y-4">
        {result.warnings.length > 0 && <div role="status" className="rounded-md border border-amber/30 bg-amber/[.05] p-3 text-xs leading-5 text-amber"><ul className="list-inside list-disc space-y-1">{result.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul></div>}
        <dl className="grid gap-3 sm:grid-cols-2">
          {([["Scheme", result.protocol], ["Host", result.hostname], ["Port", result.port], ["Path", result.pathname], ["Fragment", result.fragment || "(none)"], ["Credentials included", result.hasCredentials ? "Yes (hidden)" : "No"]] as const).map(([label, value]) => <div key={label} className="rounded-md border border-line bg-ink p-3"><dt className="text-xs text-gray-500">{label}</dt><dd className="mt-1 break-all font-mono text-xs">{value}</dd></div>)}
        </dl>
        <div><h3 className="mb-2 text-xs font-medium text-gray-400">QUERY PARAMETERS ({result.query.length})</h3>{result.query.length === 0 ? <p className="text-xs text-gray-500">No query parameters.</p> : <dl className="space-y-2">{result.query.map(([key, value], index) => <div key={`${key}-${index}`} className="grid gap-1 rounded-md border border-line bg-ink p-3 sm:grid-cols-[1fr_2fr]"><dt className="break-all font-mono text-xs text-gray-400">{key}</dt><dd className="break-all font-mono text-xs">{value || "(empty)"}</dd></div>)}</dl>}</div>
      </div>}
    </div>
  );
}
