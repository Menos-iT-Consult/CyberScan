"use client";

import { useState, type FormEvent } from "react";
import { analyzeCspPolicy, type LocalCheck } from "./utility-logic";

const examples = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
const statusClass: Record<LocalCheck["status"], string> = {
  good: "border-emerald/30 bg-emerald/5 text-emerald",
  review: "border-amber/30 bg-amber/5 text-amber",
  risk: "border-rose-500/30 bg-rose-500/5 text-rose-400",
  "not-provided": "border-line bg-muted text-gray-400",
};

export default function CspValidator() {
  const [policy, setPolicy] = useState("");
  const [result, setResult] = useState<ReturnType<typeof analyzeCspPolicy> | null>(null);
  const [error, setError] = useState("");

  function analyze(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      setResult(analyzeCspPolicy(policy));
      setError("");
    } catch (reason) {
      setResult(null);
      setError(reason instanceof Error ? reason.message : "Could not analyze the policy.");
    }
  }

  return (
    <div className="space-y-5">
      <form onSubmit={analyze} className="space-y-4 rounded-lg border border-line bg-panel p-4 sm:p-5">
        <label className="block text-sm text-gray-300">
          Content-Security-Policy header value
          <textarea value={policy} onChange={(event) => setPolicy(event.target.value)} rows={6} spellCheck={false} className="mt-2 w-full resize-y rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-xs leading-5 text-gray-100" placeholder={examples} />
        </label>
        <div className="flex flex-wrap gap-2">
          <button type="submit" className="rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Analyze policy</button>
          <button type="button" onClick={() => { setPolicy(examples); setResult(null); setError(""); }} className="rounded-md border border-line px-4 py-2 text-sm text-gray-300 hover:bg-muted">Load example</button>
          <button type="button" onClick={() => { setPolicy(""); setResult(null); setError(""); }} className="rounded-md border border-line px-4 py-2 text-sm text-gray-400 hover:bg-muted">Clear</button>
        </div>
      </form>

      {error && <p role="alert" className="rounded-md border border-rose-500/30 p-3 text-sm text-rose-400">{error}</p>}
      {result && <>
        <section className="rounded-lg border border-line bg-panel p-4 sm:p-5">
          <h2 className="text-sm font-semibold">Policy directives</h2>
          <ul className="mt-3 space-y-2">
            {result.directives.map(([name, value]) => <li key={name} className="break-all rounded bg-ink px-3 py-2 font-mono text-xs text-gray-300">{name}{value ? ` ${value}` : ""}</li>)}
          </ul>
        </section>
        <section aria-label="CSP findings" className="space-y-3">
          <h2 className="text-sm font-semibold">Review results</h2>
          {result.checks.map((check, index) => <article key={`${check.name}-${index}`} className={`rounded-lg border p-4 ${statusClass[check.status]}`}>
            <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="text-sm font-medium">{check.name}</h3><span className="text-[10px] uppercase tracking-wide">{check.status}</span></div>
            <p className="mt-2 text-xs leading-5 text-gray-300">{check.detail}</p>
            <p className="mt-1 text-xs leading-5 text-gray-400">{check.recommendation}</p>
          </article>)}
        </section>
      </>}
    </div>
  );
}
