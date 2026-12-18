"use client";

import { useState, type FormEvent } from "react";
import { analyzeDnsPosture, type DnsPostureInput, type LocalCheck } from "./utility-logic";

const statusClass: Record<LocalCheck["status"], string> = {
  good: "border-emerald/30 bg-emerald/5 text-emerald",
  review: "border-amber/30 bg-amber/5 text-amber",
  risk: "border-rose-500/30 bg-rose-500/5 text-rose-400",
  "not-provided": "border-line bg-muted text-gray-400",
};

const initialInput: DnsPostureInput = { spf: "", dmarc: "", caa: "", mtaSts: "", tlsRpt: "", dnssec: "unknown" };

export default function DnsPostureChecker() {
  const [input, setInput] = useState(initialInput);
  const [checks, setChecks] = useState<LocalCheck[] | null>(null);

  function update(field: keyof DnsPostureInput, value: string) {
    setInput((current) => ({ ...current, [field]: value }));
  }

  function analyze(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setChecks(analyzeDnsPosture(input));
  }

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-amber/30 bg-amber/5 p-4 text-xs leading-5 text-gray-300">
        Paste DNS values you have already collected. This page does not perform DNS queries or confirm that pasted records are published.
      </div>
      <form onSubmit={analyze} className="grid gap-4 rounded-lg border border-line bg-panel p-4 sm:grid-cols-2 sm:p-5">
        <label className="block text-sm text-gray-300">
          SPF TXT value
          <textarea value={input.spf} onChange={(event) => update("spf", event.target.value)} rows={3} className="mt-2 w-full resize-y rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-xs leading-5 text-gray-100" placeholder="v=spf1 include:mail.example.com -all" />
        </label>
        <label className="block text-sm text-gray-300">
          DMARC TXT value
          <textarea value={input.dmarc} onChange={(event) => update("dmarc", event.target.value)} rows={3} className="mt-2 w-full resize-y rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-xs leading-5 text-gray-100" placeholder="v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com" />
        </label>
        <label className="block text-sm text-gray-300">
          CAA records (one per line)
          <textarea value={input.caa} onChange={(event) => update("caa", event.target.value)} rows={3} className="mt-2 w-full resize-y rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-xs leading-5 text-gray-100" placeholder={'0 issue "letsencrypt.org"'} />
        </label>
        <label className="block text-sm text-gray-300">
          MTA-STS TXT value
          <textarea value={input.mtaSts} onChange={(event) => update("mtaSts", event.target.value)} rows={3} className="mt-2 w-full resize-y rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-xs leading-5 text-gray-100" placeholder="v=STSv1; id=20261218" />
        </label>
        <label className="block text-sm text-gray-300">
          TLS-RPT TXT value
          <textarea value={input.tlsRpt} onChange={(event) => update("tlsRpt", event.target.value)} rows={3} className="mt-2 w-full resize-y rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-xs leading-5 text-gray-100" placeholder="v=TLSRPTv1; rua=mailto:tlsrpt@example.com" />
        </label>
        <label className="block text-sm text-gray-300">
          DNSSEC status (as independently verified)
          <select value={input.dnssec} onChange={(event) => update("dnssec", event.target.value)} className="mt-2 w-full rounded-md border border-line bg-ink px-3 py-2.5 text-sm text-gray-100">
            <option value="unknown">Unknown / not checked</option>
            <option value="enabled">Enabled</option>
            <option value="disabled">Disabled</option>
          </select>
        </label>
        <div className="flex flex-wrap gap-2 sm:col-span-2">
          <button type="submit" className="rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Review records</button>
          <button type="button" onClick={() => { setInput(initialInput); setChecks(null); }} className="rounded-md border border-line px-4 py-2 text-sm text-gray-400 hover:bg-muted">Clear</button>
        </div>
      </form>

      {checks && <section aria-label="DNS posture review" className="space-y-3">
        <h2 className="text-sm font-semibold">Local review results</h2>
        {checks.map((check) => <article key={check.name} className={`rounded-lg border p-4 ${statusClass[check.status]}`}>
          <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="text-sm font-medium">{check.name}</h3><span className="text-[10px] uppercase tracking-wide">{check.status}</span></div>
          <p className="mt-2 text-xs leading-5 text-gray-300">{check.detail}</p>
          <p className="mt-1 text-xs leading-5 text-gray-400">{check.recommendation}</p>
        </article>)}
      </section>}
    </div>
  );
}
