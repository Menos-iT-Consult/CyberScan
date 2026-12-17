"use client";

import { useState } from "react";
import { Check, Network, X } from "lucide-react";
import { calculateIPv4Cidr, type CidrCalculation } from "./utility-logic";

export default function CidrCalculator() {
  const [address, setAddress] = useState("");
  const [cidr, setCidr] = useState("");
  const [result, setResult] = useState<CidrCalculation | null>(null);
  const [error, setError] = useState("");

  function calculate() {
    setResult(null);
    setError("");
    try {
      setResult(calculateIPv4Cidr(address, cidr));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not calculate this CIDR block.");
    }
  }

  return (
    <div>
      <div className="mb-4 flex items-center gap-2"><Network size={17} className="text-gray-400" /><h2 className="text-sm font-medium">IPv4 CIDR & scope calculator</h2></div>
      <p className="mb-4 text-xs text-gray-400">Check whether an address falls inside a CIDR block and inspect its network range. Calculation stays in this browser.</p>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="text-xs text-gray-400">IP address
          <input value={address} onChange={(event) => { setAddress(event.target.value); setResult(null); setError(""); }} autoComplete="off" spellCheck={false} placeholder="10.0.0.42" className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-sm text-gray-100 outline-none focus:border-amber" />
        </label>
        <label className="text-xs text-gray-400">CIDR block
          <input value={cidr} onChange={(event) => { setCidr(event.target.value); setResult(null); setError(""); }} autoComplete="off" spellCheck={false} placeholder="10.0.0.0/24" className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 font-mono text-sm text-gray-100 outline-none focus:border-amber" />
        </label>
      </div>
      <button type="button" onClick={calculate} className="mt-4 rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Calculate locally</button>
      {error && <p role="alert" className="mt-4 rounded-md border border-rose-400/30 bg-rose-400/[.05] p-3 text-sm text-rose-400">{error}</p>}
      {result && (
        <div className="mt-5">
          <p className={`flex items-center gap-2 rounded-md border p-3 text-sm ${result.includesAddress ? "border-emerald/30 bg-emerald/5 text-emerald" : "border-line bg-ink text-gray-400"}`}>
            {result.includesAddress ? <Check size={16}/> : <X size={16}/>}
            {result.includesAddress ? `${address.trim()} is inside this CIDR block.` : `${address.trim()} is outside this CIDR block.`}
          </p>
          <dl className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {[
              ["Network", result.network],
              ["Broadcast", result.broadcast],
              ["Prefix length", `/${result.prefix}`],
              ["First usable", result.firstUsable],
              ["Last usable", result.lastUsable],
              ["Total addresses", result.addressCount.toLocaleString()],
            ].map(([label, value]) => <div key={label} className="rounded-md border border-line bg-ink p-3"><dt className="text-xs text-gray-400">{label}</dt><dd className="mt-1 font-mono text-sm">{value}</dd></div>)}
          </dl>
          {result.prefix >= 31 && <p className="mt-3 text-xs text-gray-400">For /31 and /32 blocks, this calculator reports the address or point-to-point pair as usable.</p>}
        </div>
      )}
    </div>
  );
}
