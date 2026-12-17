"use client";

import { useState } from "react";
import { AlertTriangle, Check, LockKeyhole } from "lucide-react";
import { decodeJwt, isJsonObject, type JwtDecoded } from "./utility-logic";

function formatClaimTime(value: unknown): string | null {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  const date = new Date(value * 1000);
  if (Number.isNaN(date.getTime())) return "Invalid timestamp";
  return `${date.toLocaleString()} (${date.toISOString()})`;
}

function ClaimTime({ name, value }: { name: "iat" | "exp" | "nbf"; value: unknown }) {
  const formatted = formatClaimTime(value);
  if (!formatted) return null;
  return <div className="rounded-md border border-line bg-ink px-3 py-2"><dt className="font-mono text-xs text-gray-400">{name}</dt><dd className="mt-1 text-xs">{formatted}</dd></div>;
}

export default function JwtInspector() {
  const [token, setToken] = useState("");
  const [decoded, setDecoded] = useState<JwtDecoded | null>(null);
  const [error, setError] = useState("");

  function inspect() {
    setDecoded(null);
    setError("");
    try {
      setDecoded(decodeJwt(token));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not decode the token.");
    }
  }

  const header = isJsonObject(decoded?.header) ? decoded.header : null;
  const payload = isJsonObject(decoded?.payload) ? decoded.payload : null;
  const weakAlgorithm = header?.alg?.toString().toLowerCase() === "none";

  return (
    <div>
      <div className="mb-4 flex items-center gap-2"><LockKeyhole size={17} className="text-gray-400" /><h2 className="text-sm font-medium">JWT decoder & inspector</h2></div>
      <label htmlFor="jwt-input" className="mb-2 block text-xs text-gray-400">Compact token</label>
      <textarea
        id="jwt-input"
        value={token}
        onChange={(event) => { setToken(event.target.value); setDecoded(null); setError(""); }}
        maxLength={20000}
        rows={4}
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        placeholder="Paste a JWT to decode its header and payload locally"
        className="w-full resize-y rounded-md border border-line bg-ink p-3 font-mono text-xs leading-6 outline-none focus:border-amber"
      />
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <button type="button" onClick={inspect} className="rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Decode locally</button>
        <p className="text-xs text-gray-400">Decoding does not verify the signature or validate token claims.</p>
      </div>
      {error && <p role="alert" className="mt-4 rounded-md border border-rose-400/30 bg-rose-400/[.05] p-3 text-sm text-rose-400">{error}</p>}
      {decoded && (
        <div className="mt-5 space-y-4">
          {weakAlgorithm ? (
            <p role="alert" className="flex items-center gap-2 rounded-md border border-rose-400/30 bg-rose-400/[.05] p-3 text-sm text-rose-400">
              <AlertTriangle size={16} />Weak configuration: header uses alg &quot;none&quot;.
            </p>
          ) : (
            <p className="flex items-center gap-2 text-xs text-gray-400"><Check size={14} />Decoded locally; signature was not verified.</p>
          )}
          {payload && (
            <dl className="grid gap-2 sm:grid-cols-3">
              <ClaimTime name="iat" value={payload.iat} />
              <ClaimTime name="exp" value={payload.exp} />
              <ClaimTime name="nbf" value={payload.nbf} />
            </dl>
          )}
          <div className="grid gap-4 lg:grid-cols-2">
            <div><h3 className="mb-2 text-xs font-medium text-gray-400">HEADER</h3><pre className="max-h-80 overflow-auto rounded-md border border-line bg-ink p-3 font-mono text-xs leading-5">{JSON.stringify(decoded.header, null, 2)}</pre></div>
            <div><h3 className="mb-2 text-xs font-medium text-gray-400">PAYLOAD</h3><pre className="max-h-80 overflow-auto rounded-md border border-line bg-ink p-3 font-mono text-xs leading-5">{JSON.stringify(decoded.payload, null, 2)}</pre></div>
          </div>
        </div>
      )}
    </div>
  );
}
