"use client";

import { useState } from "react";
import { Clipboard, FileUp, Hash } from "lucide-react";

type HashAlgorithm = "SHA-256" | "SHA-384" | "SHA-512";
const MAX_FILE_BYTES = 10 * 1024 * 1024;

function toHex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export default function HashCalculator() {
  const [algorithm, setAlgorithm] = useState<HashAlgorithm>("SHA-256");
  const [input, setInput] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [digest, setDigest] = useState("");
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);

  async function calculate() {
    setError("");
    setDigest("");
    setCopied(false);
    try {
      let data: BufferSource;
      if (file) {
        if (file.size > MAX_FILE_BYTES) throw new Error("Choose a file smaller than 10 MiB.");
        data = await file.arrayBuffer();
      } else {
        data = new TextEncoder().encode(input);
      }
      setDigest(toHex(await crypto.subtle.digest(algorithm, data)));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not calculate the digest.");
    }
  }

  async function copyDigest() {
    try {
      await navigator.clipboard.writeText(digest);
      setCopied(true);
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? `Clipboard access failed: ${reason.message}` : "Clipboard access failed.");
    }
  }

  return (
    <div>
      <div className="mb-3 flex items-center gap-2"><Hash size={17} className="text-gray-400"/><h2 className="text-sm font-medium">Hash calculator</h2></div>
      <p className="mb-4 text-xs text-gray-400">Calculate SHA-2 digests locally for text or files. Input never leaves this browser; file limit is 10 MiB.</p>
      <div className="mb-4 grid gap-3 sm:grid-cols-2">
        <label className="text-xs text-gray-400">Algorithm
          <select value={algorithm} onChange={(event) => { setAlgorithm(event.target.value as HashAlgorithm); setDigest(""); }} className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 text-sm text-gray-100">
            <option>SHA-256</option><option>SHA-384</option><option>SHA-512</option>
          </select>
        </label>
        <label className="text-xs text-gray-400">Optional file
          <span className="mt-2 flex items-center gap-2 rounded-md border border-line bg-ink px-3 py-2.5 text-sm text-gray-300"><FileUp size={15}/><input type="file" onChange={(event) => { setFile(event.target.files?.[0] ?? null); setDigest(""); setError(""); }} className="min-w-0 flex-1 text-xs file:mr-2 file:border-0 file:bg-transparent file:text-xs file:text-amber"/></span>
        </label>
      </div>
      <label htmlFor="hash-input" className="mb-2 block text-xs text-gray-400">Text input (ignored when a file is selected)</label>
      <textarea id="hash-input" value={input} onChange={(event) => { setInput(event.target.value); setDigest(""); setError(""); }} maxLength={1000000} rows={4} spellCheck={false} className="w-full resize-y rounded-md border border-line bg-ink p-3 font-mono text-xs leading-6 outline-none focus:border-amber" placeholder="Enter text to hash locally"/>
      {file && <p className="mt-2 text-xs text-gray-500">Selected: {file.name} · {(file.size / 1024).toFixed(1)} KiB</p>}
      <button type="button" onClick={() => void calculate()} className="mt-4 rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover">Calculate digest</button>
      {error && <p role="alert" className="mt-4 rounded-md border border-rose-400/30 p-3 text-sm text-rose-400">{error}</p>}
      {digest && <div className="mt-5"><div className="mb-2 flex items-center justify-between"><h3 className="text-xs font-medium text-gray-400">SHA-2 DIGEST</h3><button type="button" onClick={() => void copyDigest()} className="inline-flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1.5 text-xs hover:bg-muted"><Clipboard size={13}/>{copied ? "Copied" : "Copy"}</button></div><code className="block break-all rounded-md border border-line bg-ink p-3 font-mono text-xs">{digest}</code></div>}
    </div>
  );
}
