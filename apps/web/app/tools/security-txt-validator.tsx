"use client";

import { useState, type FormEvent } from "react";
import { analyzeSecurityTxt, type LocalCheck } from "./utility-logic";

const example = "Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\nPreferred-Languages: en\nCanonical: https://example.com/.well-known/security.txt";
const statusClass: Record<LocalCheck["status"], string> = {
  good: "border-emerald/30 bg-emerald/5 text-emerald",
  review: "border-amber/30 bg-amber/5 text-amber",
  risk: "border-rose-500/30 bg-rose-500/5 text-rose-400",
  "not-provided": "border-line bg-muted text-gray-400",
};

export default function SecurityTxtValidator() {
  const [document, setDocument] = useState("");
  const [checks, setChecks] = useState<LocalCheck[] | null>(null);
  const [error, setError] = useState("");

  function validate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      setChecks(analyzeSecurityTxt(document).checks);
      setError("");
    } catch (reason) {
      setChecks(null);
      setError(reason instanceof Error ? reason.message : "Could not validate security.txt.");
    }
  }

  return (
    <div className="space-y-5">
      <form onSubmit={validate} className="space-y-4 rounded-lg border border-line bg-panel p-4 sm:p-5">
        <label className="block text-sm text-gray-300">
          security.txt contents
          <textarea value={document} onChange={(event) => setDocument(event.target.value)} rows={8} spellCheck={false} className="mt-2 w-full resize-y rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-xs leading-5 text-gray-100" placeholder={example} />
        </label>
        <div className="flex flex-wrap gap-2">
          <button type="submit" className="rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Validate file</button>
          <button type="button" onClick={() => { setDocument(example); setChecks(null); setError(""); }} className="rounded-md border border-line px-4 py-2 text-sm text-gray-300 hover:bg-muted">Load example</button>
          <button type="button" onClick={() => { setDocument(""); setChecks(null); setError(""); }} className="rounded-md border border-line px-4 py-2 text-sm text-gray-400 hover:bg-muted">Clear</button>
        </div>
      </form>

      {error && <p role="alert" className="rounded-md border border-rose-500/30 p-3 text-sm text-rose-400">{error}</p>}
      {checks && <section aria-label="security.txt validation results" className="space-y-3">
        <h2 className="text-sm font-semibold">Validation results</h2>
        {checks.map((check) => <article key={check.name} className={`rounded-lg border p-4 ${statusClass[check.status]}`}>
          <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="text-sm font-medium">{check.name}</h3><span className="text-[10px] uppercase tracking-wide">{check.status}</span></div>
          <p className="mt-2 text-xs leading-5 text-gray-300">{check.detail}</p>
          <p className="mt-1 text-xs leading-5 text-gray-400">{check.recommendation}</p>
        </article>)}
      </section>}
    </div>
  );
}
