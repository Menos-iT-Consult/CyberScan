"use client";

import { useState } from "react";
import { Clipboard, Hash } from "lucide-react";
import { convertText, type ConversionMode } from "./utility-logic";

const modes: Array<{ value: ConversionMode; label: string }> = [
  { value: "base64", label: "Base64 (UTF-8)" },
  { value: "url", label: "URL component" },
  { value: "hex", label: "Hex (UTF-8)" },
  { value: "html", label: "HTML entities" },
  { value: "sha256", label: "SHA-256" },
];

export default function TextConverter() {
  const [mode, setMode] = useState<ConversionMode>("base64");
  const [action, setAction] = useState<"encode" | "decode">("encode");
  const [input, setInput] = useState("");
  const [output, setOutput] = useState("");
  const [hasOutput, setHasOutput] = useState(false);
  const [error, setError] = useState("");
  const [processing, setProcessing] = useState(false);
  const [copied, setCopied] = useState(false);

  async function convert() {
    setError("");
    setOutput("");
    setHasOutput(false);
    setCopied(false);
    setProcessing(true);
    try {
      setOutput(await convertText(input, mode, action));
      setHasOutput(true);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not convert this input.");
    } finally {
      setProcessing(false);
    }
  }

  async function copyOutput() {
    try {
      await navigator.clipboard.writeText(output);
      setCopied(true);
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? `Clipboard access failed: ${reason.message}` : "Clipboard access failed.");
    }
  }

  return (
    <div>
      <div className="mb-4 flex items-center gap-2"><Hash size={17} className="text-gray-400" /><h2 className="text-sm font-medium">Encoder, decoder & hasher</h2></div>
      <div className="mb-4 grid gap-3 sm:grid-cols-2">
        <label className="text-xs text-gray-400">Operation
          <select value={mode} onChange={(event) => { const nextMode = event.target.value as ConversionMode; setMode(nextMode); if (nextMode === "sha256") setAction("encode"); setOutput(""); setHasOutput(false); setError(""); }} className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 text-sm text-gray-100">
            {modes.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
          </select>
        </label>
        <label className="text-xs text-gray-400">Direction
          <select value={action} disabled={mode === "sha256"} onChange={(event) => { setAction(event.target.value as "encode" | "decode"); setOutput(""); setHasOutput(false); setError(""); }} className="mt-2 block w-full rounded-md border border-line bg-ink px-3 py-2.5 text-sm text-gray-100 disabled:opacity-50">
            <option value="encode">{mode === "sha256" ? "Hash (one-way)" : "Encode"}</option>
            <option value="decode">Decode</option>
          </select>
        </label>
      </div>
      <label htmlFor="convert-input" className="mb-2 block text-xs text-gray-400">Input</label>
      <textarea id="convert-input" value={input} onChange={(event) => { setInput(event.target.value); setOutput(""); setHasOutput(false); setError(""); setCopied(false); }} maxLength={100000} rows={5} spellCheck={false} className="w-full resize-y rounded-md border border-line bg-ink p-3 font-mono text-xs leading-6 outline-none focus:border-amber" placeholder="Enter text to transform locally" />
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <button type="button" disabled={processing} onClick={() => void convert()} className="rounded-md bg-amber px-4 py-2 text-sm font-medium text-amber-contrast hover:bg-amber-hover disabled:opacity-50">{processing ? "Working…" : mode === "sha256" ? "Hash locally" : `${action === "encode" ? "Encode" : "Decode"} locally`}</button>
        <span className="text-xs text-gray-400">SHA-256 uses Web Crypto; no input is uploaded.</span>
      </div>
      {error && <p role="alert" className="mt-4 rounded-md border border-rose-400/30 bg-rose-400/[.05] p-3 text-sm text-rose-400">{error}</p>}
      {hasOutput && (
        <div className="mt-5">
          <div className="mb-2 flex items-center justify-between"><h3 className="text-xs font-medium text-gray-400">RESULT</h3><button type="button" onClick={() => void copyOutput()} className="inline-flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1.5 text-xs hover:bg-muted"><Clipboard size={13}/>{copied ? "Copied" : "Copy"}</button></div>
          <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded-md border border-line bg-ink p-3 font-mono text-xs leading-5">{output}</pre>
        </div>
      )}
    </div>
  );
}
